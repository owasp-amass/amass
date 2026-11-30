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
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// exposedGraph answers value searches for the exposure property.
type exposedGraph struct {
	graphtest.FakeGraph
	exposed map[string][]graph.Asset // kind -> URLs
}

func (g exposedGraph) FindByTagValue(_ context.Context, assetType, name, value string, _ bool,
	_ int) ([]graph.Asset, bool, error) {
	if name != semantics.ExposureProperty || assetType != "URL" {
		return nil, false, nil
	}
	return g.exposed[value], false, nil
}

func (exposedGraph) FindByAttribute(context.Context, string, string, string, bool, int) ([]graph.Asset, bool,
	error) {
	return nil, false, nil
}

// Only the exposed paths on the footprint's hosts are noted, with the
// check's title.
func TestExposedFiles(t *testing.T) {
	url := func(id, raw string) graph.Asset {
		return graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw}}
	}
	own := url("u1", "https://www.example.com/.git/HEAD")
	other := url("u2", "https://www.example.net/.env")
	host := graph.Asset{ID: "h1", Type: "FQDN", Key: "www.example.com", Content: map[string]any{"name": "www.example.com"}}
	g := exposedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{"u1": own, "u2": other,
		"h1": host}, Links: []graph.Relation{{ID: "d1", FromID: "u1", ToID: "h1", Label: "domain",
		Type: "SimpleRelation"}}},
		exposed: map[string][]graph.Asset{"git_repository": {own}, "env_file": {other}}}

	var got []string
	if err := exposedFiles(context.Background(), g, map[string]graph.Asset{"h1": host},
		func(example string) { got = append(got, example) }); err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://www.example.com/.git/HEAD (Git repository)"}; !slices.Equal(got, want) {
		t.Errorf("exposed = %q, want %q", got, want)
	}
}
