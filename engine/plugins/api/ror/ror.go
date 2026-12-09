// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ror

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// record is the part of a ROR schema v2 organization record the collector
// reads.
type record struct {
	ID          string         `json:"id"`
	Status      string         `json:"status"`
	Names       []recordName   `json:"names"`
	Domains     []string       `json:"domains"`
	Links       []recordLink   `json:"links"`
	ExternalIDs []externalID   `json:"external_ids"`
	Relations   []relationship `json:"relationships"`
}

type recordName struct {
	Value string   `json:"value"`
	Types []string `json:"types"`
}

type recordLink struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type externalID struct {
	Type      string   `json:"type"`
	All       []string `json:"all"`
	Preferred string   `json:"preferred"`
}

type relationship struct {
	Type  string `json:"type"`
	Label string `json:"label"`
	ID    string `json:"id"`
}

// queryAnswer is ROR's answer to a search: the records found.
type queryAnswer struct {
	Items []record `json:"items"`
}

// namedRecord returns the one active record of a search answer known by
// name (its normalized form, key), other than as an acronym, or false when
// none or several are. ROR's search ranks records by any word they share
// with the query, so the name itself must match.
func namedRecord(body []byte, key func(string) string, name string) (record, bool) {
	var a queryAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		return record{}, false
	}
	want := key(name)
	if want == "" {
		return record{}, false
	}
	var out []record
	for _, r := range a.Items {
		if r.ID == "" || (r.Status != "" && r.Status != "active") {
			continue
		}
		if slices.ContainsFunc(r.AllNames(), func(n string) bool { return key(n) == want }) {
			out = append(out, r)
		}
	}
	if len(out) != 1 {
		return record{}, false
	}
	return out[0], true
}

// DisplayName is the name ROR shows the organization by.
func (r record) DisplayName() string {
	for _, n := range r.Names {
		if slices.Contains(n.Types, "ror_display") {
			return strings.TrimSpace(n.Value)
		}
	}
	if len(r.Names) > 0 {
		return strings.TrimSpace(r.Names[0].Value)
	}
	return ""
}

// AllNames are the record's names other than acronyms, which too many
// organizations share to match one by.
func (r record) AllNames() []string {
	var out []string
	for _, n := range r.Names {
		if v := strings.TrimSpace(n.Value); v != "" && (len(n.Types) != 1 || n.Types[0] != "acronym") {
			out = append(out, v)
		}
	}
	return out
}

// Websites are the record's website links and its domains, as URLs, each
// once.
func (r record) Websites() []string {
	var out []string
	add := func(u string) {
		if u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	for _, l := range r.Links {
		if l.Type != "website" {
			continue
		}
		if u, err := url.Parse(strings.TrimSpace(l.Value)); err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
			u.Hostname() != "" {
			add(u.String())
		}
	}
	for _, d := range r.Domains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !strings.ContainsAny(d, "/: ") {
			add("https://" + d + "/")
		}
	}
	return out
}

// externalIDs are the record's identifiers in other registries the collector
// keeps, as the Identifier type each is stored under and its preferred value
// (or its first).
func (r record) externalIDs() map[string]string {
	out := map[string]string{}
	for _, x := range r.ExternalIDs {
		idType, ok := externalTypes[strings.ToLower(x.Type)]
		if !ok {
			continue
		}
		v := strings.TrimSpace(x.Preferred)
		if v == "" && len(x.All) > 0 {
			v = strings.TrimSpace(x.All[0])
		}
		if v != "" {
			out[idType] = v
		}
	}
	return out
}

// externalTypes maps ROR's external identifier types to the Identifier types
// they are stored as. GRID, retired, is not kept.
var externalTypes = map[string]string{
	"wikidata": "wikidata_qid",
	"isni":     "isni",
	"fundref":  "crossref_funder_id",
}
