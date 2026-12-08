// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// Two records of one organization that give the same official website, as
// http or https, with or without www, wait for review; a profile on a shared
// platform and a department's page under the site are not that website.
func TestSharedOfficialWebsite(t *testing.T) {
	g := graphtest.NewOrgGraph()
	site := func(id, raw, host, path string) {
		g.Graph.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": host, "path": path}}
	}
	site("u1", "http://www.acme.example/", "www.acme.example", "/")
	site("u2", "https://acme.example", "acme.example", "")
	site("u3", "https://www.facebook.com/acme", "www.facebook.com", "/acme")
	site("u4", "https://www.acme.example/library", "www.acme.example", "/library")

	g.Org("1", "acme university", "", "", "")
	g.Org("2", "acme university", "", "", "")
	g.Org("3", "acme widgets", "", "", "")
	g.Org("4", "acme library", "", "", "")
	g.Link("1", "u1", "website")
	g.Link("2", "u2", "website")
	g.Link("2", "u3", "website")
	g.Link("3", "u3", "website")
	g.Link("4", "u4", "website")

	r, err := FindDuplicateOrganizations(context.Background(), g.Graph)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range r.Candidates {
		ids := []string{c.Survivor.ID, c.Duplicate.ID}
		slices.Sort(ids)
		var sigs []string
		for _, s := range c.Signals {
			sigs = append(sigs, s.Signal)
		}
		switch {
		case slices.Equal(ids, []string{"1", "2"}):
			found = true
			if !slices.Contains(sigs, "shared_official_website") || c.Decision != GapReview {
				t.Errorf("1/2: %s on %v, want review with the shared website", c.Decision, sigs)
			}
		case slices.Contains(sigs, "shared_official_website"):
			t.Errorf("%v share no official website: %v", ids, sigs)
		}
	}
	if !found {
		t.Errorf("the two records were not compared: %+v", r.Candidates)
	}

	if k := websiteKey(g.Graph.Assets["u1"]); k != websiteKey(g.Graph.Assets["u2"]) || k != "acme.example" {
		t.Errorf("website keys %q, %q", k, websiteKey(g.Graph.Assets["u2"]))
	}
	if k := websiteKey(g.Graph.Assets["u3"]); k != "" {
		t.Errorf("a platform profile has the key %q", k)
	}
}
