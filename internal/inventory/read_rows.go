// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"fmt"
	"strings"
	"time"
)

// findColumns says which of the headers hold what: the columns the user
// named, and for what they named none the headers known for it.
func findColumns(headers []string, named map[string]string) (map[string][]string, error) {
	byName := map[string][]string{}
	for _, h := range headers {
		byName[header(h)] = append(byName[header(h)], h)
	}
	known := map[string][]string{}
	for _, ki := range kinds {
		known[string(ki.kind)] = ki.headers
	}
	for role, list := range attributeHeaders {
		known[role] = list
	}

	out := map[string][]string{}
	taken := map[string]bool{}
	for role, column := range named {
		found := byName[header(column)]
		if len(found) == 0 {
			return nil, fmt.Errorf("the inventory has no column %q (its columns: %s)", column, strings.Join(headers, ", "))
		}
		out[role] = found
		for _, h := range found {
			taken[h] = true
		}
	}
	for _, role := range Roles() {
		if _, ok := named[role]; ok {
			continue
		}
		for _, alias := range known[role] {
			for _, h := range byName[alias] {
				if !taken[h] {
					out[role] = append(out[role], h)
					taken[h] = true
				}
			}
		}
	}
	return out, nil
}

// values are a row's values in the columns that hold a thing, a cell that
// lists several split into each when the thing cannot hold what divides
// them.
func values(row map[string]string, cols map[string][]string, role string, divide string) []string {
	var out []string
	for _, h := range cols[role] {
		cell := strings.TrimSpace(row[h])
		if cell == "" {
			continue
		}
		if divide == "" {
			out = append(out, cell)
			continue
		}
		for _, part := range strings.FieldsFunc(cell, func(r rune) bool { return strings.ContainsRune(divide, r) }) {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// What divides the values of a cell that lists several.
const (
	listMarks  = ",;|\n"
	listSpaces = ",;|\n \t"
)

// first is the first value of a row in the columns that hold a thing.
func first(row map[string]string, cols map[string][]string, role string) string {
	if v := values(row, cols, role, ""); len(v) > 0 {
		return v[0]
	}
	return ""
}

// rowItems are the assets a row names. A row that names a host with a port
// also names the service there; an address beside a name is where the name
// points; an organization beside another asset owns it, and alone is the
// asset.
func rowItems(row map[string]string, cols map[string][]string) []Item {
	var items []Item
	add := func(k Kind, value string) *Item {
		key, ok := Key(k, value)
		if !ok {
			return nil
		}
		for i := range items {
			if items[i].Kind == k && items[i].Key == key {
				return &items[i]
			}
		}
		items = append(items, Item{Kind: k, Key: key, Label: strings.TrimSpace(value)})
		return &items[len(items)-1]
	}

	// the plain layout: a kind and the asset
	if k := Kind(strings.ToLower(first(row, cols, colKind))); k != "" {
		if _, ok := info(k); ok {
			add(k, first(row, cols, colAsset))
		}
	}

	var hosts, addresses []string
	for _, v := range values(row, cols, string(Address), listSpaces) {
		if it := add(Address, v); it != nil {
			addresses = append(addresses, it.Key)
			hosts = append(hosts, it.Key)
		}
	}
	for _, v := range values(row, cols, string(Name), listSpaces) {
		// a column of hosts holds addresses too
		if it := add(Address, v); it != nil {
			addresses = append(addresses, it.Key)
			hosts = append(hosts, it.Key)
			continue
		}
		if it := add(Name, v); it != nil {
			hosts = append(hosts, it.Key)
		}
	}
	for i := range items {
		if items[i].Kind == Name {
			for _, a := range addresses {
				items[i].Addresses = addOnce(items[i].Addresses, a)
			}
		}
	}
	for _, k := range []Kind{Network, Domain, ASN, Service, Bucket, Account} {
		for _, v := range values(row, cols, string(k), listSpaces) {
			add(k, v)
		}
	}
	for _, k := range []Kind{Certificate, URL} {
		for _, v := range values(row, cols, string(k), listMarks) {
			add(k, v)
		}
	}
	for _, port := range values(row, cols, colPort, listSpaces) {
		for _, host := range hosts {
			if key, ok := serviceKey(host, first(row, cols, colProtocol), port); ok {
				add(Service, key)
			}
		}
	}
	for _, v := range values(row, cols, string(Software), "") {
		add(Software, v)
	}
	// a row's version is its products', and its expiry its certificates',
	// in either layout
	version := first(row, cols, colVersion)
	expires, _ := ParseDate(first(row, cols, colExpires))
	for i := range items {
		switch items[i].Kind {
		case Software:
			items[i].Version = version
		case Certificate:
			items[i].Expires = expires
		}
	}

	owner := first(row, cols, colOwner)
	if len(items) == 0 {
		add(Organization, owner)
		owner = ""
	}
	var statuses []string
	for _, s := range values(row, cols, colStatus, "") {
		statuses = addOnce(statuses, strings.ToLower(s))
	}
	for i := range items {
		items[i].Owner, items[i].Statuses = owner, statuses
	}
	return items
}

// dateLayouts are the ways a date is read: with a time or without, as
// inventories and certificate tools write them. A date with slashes is
// left unread, as it can be read two ways.
var dateLayouts = []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05",
	"2006-01-02 15:04:05 MST", "2006-01-02", "Jan _2 15:04:05 2006 MST", "Jan _2 2006", "2 Jan 2006",
	"January 2, 2006"}

// ParseDate reads a date as an inventory writes it; ok is false for one
// that is empty or not read.
func ParseDate(v string) (t time.Time, ok bool) {
	v = strings.Join(strings.Fields(v), " ")
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
