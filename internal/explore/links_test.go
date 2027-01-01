// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// batched reads the relations of many assets at once, a bounded number of
// each, as the database does.
type batched struct{ graphtest.FakeGraph }

func (b batched) EdgesForAssets(ctx context.Context, ids []string, dir, label string, since time.Time, per int) (
	map[string][]graph.Relation, map[string]bool, error) {
	out, more := map[string][]graph.Relation{}, map[string]bool{}
	for _, id := range ids {
		rels, err := b.Edges(ctx, id, dir, label, since)
		if err != nil {
			return nil, nil, err
		}
		if len(rels) > per {
			rels, more[id] = rels[:per], true
		}
		out[id] = rels
	}
	return out, more, nil
}

func (b batched) EdgesPerLabel(ctx context.Context, id, dir string, _ []string, since time.Time, per int) (
	[]graph.Relation, []string, error) {
	rels, err := b.Edges(ctx, id, dir, "", since)
	var out []graph.Relation
	n := map[string]int{}
	for _, r := range rels {
		if n[r.Label]++; n[r.Label] <= per {
			out = append(out, r)
		}
	}
	return out, nil, err
}

// Every stored relation between two drawn assets is given, those between
// two neighbours of the asset that was opened too, and none that leads out
// of the drawing.
func TestLinks(t *testing.T) {
	g := exploreGraph()
	for name, e := range map[string]Explorer{"one by one": {Graph: g}, "batched": {Graph: batched{g}}} {
		check := func(drawn, fresh []string, want ...string) {
			t.Helper()
			got, err := e.Links(context.Background(), drawn, fresh)
			if err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, len(got))
			for _, edge := range got {
				ids = append(ids, edge.ID)
			}
			if !slices.Equal(ids, want) {
				t.Errorf("%s: links of %v = %v, want %v", name, drawn, ids, want)
			}
		}
		check([]string{"acme", "dom", "ip", "nb", "jane"}, nil, "acme-website-dom", "dom-a_record-ip", "nb-contains-ip")
		// only those of an asset just drawn
		check([]string{"acme", "dom", "ip", "nb"}, []string{"nb"}, "nb-contains-ip")
		check([]string{"acme", "jane"}, nil)
	}
	if _, err := (Explorer{Graph: g}).Links(context.Background(), make([]string, MaxLinked+1), nil); err == nil {
		t.Error("more assets than are ever drawn were taken")
	}
}

// A relation of an asset with more of them than are read is found from its
// other end, and by its label when both ends have too many.
func TestLinksOfHubs(t *testing.T) {
	g := exploreGraph()
	add := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label})
	}
	for i := range graph.MaxEdgeRead + 10 {
		add("dom", "node", fmt.Sprintf("n%d", i))
		add(fmt.Sprintf("m%d", i), "dns_record", "ns")
	}
	g.Assets["ns"] = graph.Asset{ID: "ns", Type: "FQDN", Key: "ns.example.net"}
	add("dom", "last", "h1")
	add("dom", "dns_record", "ns")
	got, err := Explorer{Graph: batched{g}}.Links(context.Background(), []string{"dom", "h1", "ns"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "dom-dns_record-ns" || got[1].ID != "dom-last-h1" || got[2].ID != "dom-node-h1" {
		t.Errorf("links = %+v", got)
	}
}
