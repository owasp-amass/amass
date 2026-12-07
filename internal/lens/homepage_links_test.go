// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A domain the organization's homepage links to is a candidate only when
// its label carries the own domain's label, and never when it is the
// organization's own, a shared platform's or a hosting domain's.
func TestHomepageLinkPivot(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		fg.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	page := func(id, raw, host string) {
		add(id, "URL", map[string]any{"url": raw, "host": host})
	}

	add("example.com", "FQDN", map[string]any{"name": "example.com"})
	page("home", "https://example.com/", "example.com")
	add("f1", "File", map[string]any{"url": "https://example.com/"})
	link("home", "file", "f1")
	for _, l := range []struct{ id, raw, host string }{
		{"athletics", "https://exampleathletics.com/", "exampleathletics.com"},
		{"sponsor", "https://acme.com/", "acme.com"},
		{"own", "https://www.example.com/news", "www.example.com"},
		{"hosted", "https://example.github.io/", "example.github.io"},
	} {
		page(l.id, l.raw, l.host)
		link("f1", "contains", l.id)
	}

	got := map[string]string{}
	homepageLinkPivot(context.Background(), namedGraph{fg}, []string{"example.com"}, []string{"example.com"},
		func(apex, signal, _ string, w ...graph.WitnessEdge) {
			if len(w) != 2 || w[0].Label != "file" || w[1].Label != "contains" {
				t.Errorf("%s witness %+v", apex, w)
			}
			got[apex] = signal
		})
	if len(got) != 1 || got["exampleathletics.com"] != SigHomepageLinkNamed {
		t.Errorf("candidates = %v, want exampleathletics.com alone", got)
	}
	if _, strong := HorizontalScore([]string{SigHomepageLinkNamed}, nil); strong {
		t.Error("a homepage link alone is strong")
	}
}
