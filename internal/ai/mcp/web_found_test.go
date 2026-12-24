// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// findsGraph holds names under one domain and two addresses, one of them
// known before.
type findsGraph struct {
	graph.Graph
	began time.Time
}

func (g findsGraph) NamesUnder(_ context.Context, domain string, since time.Time, _ int) (graph.NamesUnder, error) {
	return graph.NamesUnder{Total: 9, New: 1, Newest: []graph.StoredName{
		{ID: "n1", Name: "new." + domain, StoredAt: g.began.Add(2 * time.Minute)},
		{ID: "n2", Name: "old." + domain, StoredAt: since.Add(-time.Hour)}}}, nil
}

func (g findsGraph) FindAssets(ctx context.Context, t string, since time.Time, limit int) ([]graph.Asset, error) {
	if t != "IPAddress" {
		return g.Graph.FindAssets(ctx, t, since, limit)
	}
	return []graph.Asset{{ID: "a1", Type: t, Key: "198.51.100.7", CreatedAt: g.began.Add(time.Minute)},
		{ID: "a2", Type: t, Key: "198.51.100.8", CreatedAt: g.began.Add(-time.Hour)}}, nil
}

// A running enumeration's finds are what was first stored since it began,
// the latest first.
func TestWebRunFound(t *testing.T) {
	f := newWebFixture(t)
	link := f.link(true)
	_, ans, _ := f.tool(link, ToolPlanEnumeration, map[string]any{"target": "acme.example"}, "")
	var planned struct{ Plan struct{ ID string } }
	_ = json.Unmarshal(ans.Result, &planned)
	args := map[string]any{"target": "acme.example", "plan_id": planned.Plan.ID}
	_, ans, _ = f.tool(link, ToolStartEnumeration, args, "")
	if _, _, body := f.tool(link, ToolStartEnumeration, args, ans.Confirm); f.started() != 1 {
		t.Fatalf("start: %s", body)
	}
	run := f.op.Collect.Runs()[0]
	f.links.Runner.Graph = findsGraph{f.links.Runner.Graph, run.StartedAt}

	var found webFound
	if code := f.get(link+"/api/run_found?id="+run.ID, &found); code != http.StatusOK || found.Names != 1 ||
		found.Addresses != 1 || found.More || len(found.Latest) != 2 || found.Latest[0].ID != "n1" ||
		found.Latest[1].Name != "198.51.100.7" {
		t.Errorf("found = %d %+v", code, found)
	}
	var refused map[string]string
	if code := f.get(f.link(false)+"/api/run_found?id="+run.ID, &refused); code == http.StatusOK {
		t.Error("a read-only link was told what a run found")
	}
}

func TestTopmostDomains(t *testing.T) {
	got := topmost([]string{"b.example", "www.b.example", "a.example", "b.example", "nota.example"}, 2)
	if !slices.Equal(got, []string{"b.example", "a.example"}) {
		t.Errorf("topmost = %v", got)
	}
}

// The Dashboard names whose a target is, and leaves out what is not known.
func TestWebTargetRoot(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	ctx := context.Background()
	if r := f.links.targetRoot(ctx, "missing.example"); r.id != "" || r.org != "" {
		t.Errorf("a target that is not stored is %+v", r)
	}
	r := f.links.targetRoot(ctx, "owasp.org")
	if r.id == "" {
		t.Errorf("owasp.org is %+v", r)
	}
	// the answer is kept, so the Dashboard does not look it up each time
	f.links.Runner.Graph = nil
	if again := f.links.targetRoot(ctx, "owasp.org"); again != r {
		t.Errorf("looked up again: %+v", again)
	}
}
