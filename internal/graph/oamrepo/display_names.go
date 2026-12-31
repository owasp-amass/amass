// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// displayNamesMost bounds how many organizations' written names are kept;
// past it the kept names are dropped and read again as needed.
const displayNamesMost = 100000

// DisplayNames keeps, by organization ID, the name an organization was
// first recorded under as written. An organization is stored under its
// normalized name (lower case, a legal suffix such as Corporation taken
// off: "SSL Corporation" is stored as "ssl"), and the written name only
// as a name claim, so answers would otherwise show the key. A name not
// found is not kept: the claim is written just after the organization,
// and may yet come. A name is kept for the stored name it was read for: a
// merge can give the organization another.
type DisplayNames struct {
	mu    sync.Mutex
	names map[string]displayName
}

// displayName is a stored name as it was written.
type displayName struct{ stored, written string }

func (d *DisplayNames) get(id, stored string) (string, bool) {
	if d == nil {
		return "", false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	name, ok := d.names[id]
	return name.written, ok && name.stored == stored
}

func (d *DisplayNames) put(id, stored, written string) {
	if d == nil || written == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.names == nil || len(d.names) >= displayNamesMost {
		d.names = map[string]displayName{}
	}
	d.names[id] = displayName{stored, written}
}

// asset converts an entity, labelling an organization by its written name
// (graph.Asset.Display) when one is recorded. Matching and storage keep the
// stored name.
func (a Adapter) asset(ctx context.Context, e *dbt.Entity) (graph.Asset, error) {
	out, err := convert(e)
	if err != nil {
		return out, err
	}
	if o, ok := e.Asset.(*oamorg.Organization); ok {
		out.Display = a.writtenName(ctx, e, o.Name)
	}
	return out, nil
}

// writtenName is the earliest name claim of the organization whose
// normalized form is its stored name: the name it was recorded under, as
// written. It is empty when there is none, or it reads as the stored name.
func (a Adapter) writtenName(ctx context.Context, e *dbt.Entity, stored string) string {
	if name, ok := a.Display.get(e.ID, stored); ok {
		return name
	}
	if a.Repo == nil || stored == "" {
		return ""
	}

	edges, err := a.Repo.OutgoingEdges(ctx, e, time.Time{}, "id")
	if err != nil || len(edges) == 0 {
		return ""
	}
	sort.SliceStable(edges, func(i, j int) bool { return edges[i].CreatedAt.Before(edges[j].CreatedAt) })

	key := semantics.OrgNameKey(stored)
	for _, edge := range edges {
		if edge.ToEntity == nil {
			continue
		}
		ent, err := a.Repo.FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil || ent == nil {
			continue
		}
		id, ok := ent.Asset.(*general.Identifier)
		if !ok || id.Type != general.OrganizationName || id.ID == "" || id.ID == stored ||
			semantics.OrgNameKey(id.ID) != key {
			continue
		}

		a.Display.put(e.ID, stored, id.ID)
		return id.ID
	}
	return ""
}
