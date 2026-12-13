// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package jiraassets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// Mapping says where one kind of asset is kept: the object type, by its
// number, and the attribute that names the asset.
type Mapping struct {
	Kind      inventory.Kind
	TypeID    string
	Attribute string
}

// Options say how a workspace's objects are read and written.
type Options struct {
	// Mappings are the kinds kept there. A kind with no mapping is
	// neither read nor written.
	Mappings []Mapping
	// StatusAttribute and OwnerAttribute name the attributes that hold
	// an object's status and the organization that owns it, where an
	// object type has them.
	StatusAttribute string
	OwnerAttribute  string
	// VersionAttribute and ExpiresAttribute name the attributes that hold
	// a product's version and when a certificate expires, where an object
	// type has them.
	VersionAttribute string
	ExpiresAttribute string
	// SourceAttribute names a text attribute that is set, on what Amass
	// creates, to Source: a mark of where the object came from.
	SourceAttribute string
	Source          string
}

// The defaults: the attribute that names an object, and the mark.
const (
	DefaultAttribute = "Name"
	DefaultSource    = "OWASP Amass"
)

// kindType is an object type as read: its number and the numbers of the
// attributes used.
type kindType struct {
	typeID                                      string
	name, status, owner, mark, version, expires string
}

// Snapshot is what a workspace holds of the kinds mapped.
type Snapshot struct {
	types map[inventory.Kind]kindType
	held  map[inventory.Kind]map[string]bool
	// rows are the objects as an inventory's rows.
	rows []map[string]string
}

// Read reads the objects of each mapped kind's object type, and the
// numbers of the attributes the options name. An object type that lacks
// the attribute naming its assets is an error that lists the attributes
// it has. It only reads.
func (c *Client) Read(ctx context.Context, opt Options) (*Snapshot, error) {
	if len(opt.Mappings) == 0 {
		return nil, fmt.Errorf("jira-assets has no kind mapped: say which object type holds a kind, such as "+
			"%s_type, in options.export.jira-assets", inventory.Name)
	}
	s := &Snapshot{types: map[inventory.Kind]kindType{}, held: map[inventory.Kind]map[string]bool{}}
	for _, m := range opt.Mappings {
		attrs, err := c.attributes(ctx, m.TypeID)
		if err != nil {
			return nil, err
		}
		find := func(name string) string {
			for _, a := range attrs {
				if name != "" && strings.EqualFold(a.Name, strings.TrimSpace(name)) {
					return string(a.ID)
				}
			}
			return ""
		}
		wanted := m.Attribute
		if strings.TrimSpace(wanted) == "" {
			wanted = DefaultAttribute
		}
		kt := kindType{typeID: m.TypeID, name: find(wanted), status: find(opt.StatusAttribute),
			owner: find(opt.OwnerAttribute), mark: find(opt.SourceAttribute)}
		switch m.Kind {
		case inventory.Software:
			kt.version = find(opt.VersionAttribute)
		case inventory.Certificate:
			kt.expires = find(opt.ExpiresAttribute)
		}
		if kt.name == "" {
			var names []string
			for _, a := range attrs {
				names = append(names, a.Name)
			}
			sort.Strings(names)
			return nil, fmt.Errorf("object type %s has no attribute %q for the %s kind; it has: %s", m.TypeID, wanted,
				m.Kind, strings.Join(names, ", "))
		}
		s.types[m.Kind] = kt
		s.held[m.Kind] = map[string]bool{}

		objects, err := c.objects(ctx, m.TypeID)
		if err != nil {
			return nil, err
		}
		for _, o := range objects {
			value := o.value(kt.name)
			if value == "" {
				value = o.Label
			}
			if key, ok := inventory.Key(m.Kind, value); ok {
				s.held[m.Kind][key] = true
			}
			s.rows = append(s.rows, map[string]string{"kind": string(m.Kind), "asset": value,
				"status": o.value(kt.status), "owner": o.value(kt.owner), "version": o.value(kt.version),
				"expires": o.stored(kt.expires)})
		}
	}
	return s, nil
}

// Inventory gives what was read as an inventory to reconcile: each object
// as an asset of its kind, with its status, owner, version and expiry
// where the options name those attributes.
func (s *Snapshot) Inventory() (inventory.File, error) {
	if len(s.rows) == 0 {
		return inventory.File{}, nil
	}
	data, err := json.Marshal(s.rows)
	if err != nil {
		return inventory.File{}, err
	}
	return inventory.Read(bytes.NewReader(data), inventory.FormatJSON, nil)
}

// Create is one object to create: an asset of a kind, as it is named.
type Create struct {
	Kind  inventory.Kind
	Value string
}

// Wanted is what Amass holds for a subject of the kinds mapped, in the
// order of the mappings and then by name. An asset known only through
// another (a provider's address a name points at) is left out.
func Wanted(held inventory.Held, opt Options) []Create {
	var out []Create
	for _, m := range opt.Mappings {
		var values []string
		seen := map[string]bool{}
		for _, it := range held.Items {
			if it.Kind == m.Kind && !it.Derived && !seen[it.Key] {
				seen[it.Key] = true
				values = append(values, it.Label)
			}
		}
		sort.Strings(values)
		for _, v := range values {
			out = append(out, Create{Kind: m.Kind, Value: v})
		}
	}
	return out
}

// Missing is the part of what is wanted that the workspace holds no
// object for.
func (s *Snapshot) Missing(wanted []Create) []Create {
	var out []Create
	for _, c := range wanted {
		if key, ok := inventory.Key(c.Kind, c.Value); ok && !s.held[c.Kind][key] {
			out = append(out, c)
		}
	}
	return out
}

// Apply creates an object for each item, one a request, in its kind's
// object type, named by the mapped attribute and marked where the object
// type has the mark's attribute. The snapshot must be the one the items
// were found missing from: it knows the attributes' numbers. It stops at
// the first refusal and reports how many it created before it.
func (c *Client) Apply(ctx context.Context, items []Create, s *Snapshot, opt Options) (int, error) {
	mark := opt.Source
	if mark == "" {
		mark = DefaultSource
	}
	type value struct {
		Value string `json:"value"`
	}
	type attr struct {
		ID     string  `json:"objectTypeAttributeId"`
		Values []value `json:"objectAttributeValues"`
	}
	created := 0
	for _, it := range items {
		kt, ok := s.types[it.Kind]
		if !ok {
			continue
		}
		attrs := []attr{{ID: kt.name, Values: []value{{Value: it.Value}}}}
		if kt.mark != "" && kt.mark != kt.name {
			attrs = append(attrs, attr{ID: kt.mark, Values: []value{{Value: mark}}})
		}
		body := map[string]any{"objectTypeId": kt.typeID, "attributes": attrs}
		if err := c.do(ctx, http.MethodPost, "object/create", nil, body, nil); err != nil {
			return created, fmt.Errorf("after %d of %d: %w", created, len(items), err)
		}
		created++
	}
	return created, nil
}
