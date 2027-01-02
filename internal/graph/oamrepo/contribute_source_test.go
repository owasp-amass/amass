// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/review"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// A contributed property is the contribution's own tag, beside a
// collector's with the same value; the undo removes only its own, and the
// evidence names the collector of each.
func TestContributedPropertyIsItsOwnTag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	repo := openSQLite(t, "contribute-source.db")
	f := mergeFixture{t: t, ctx: ctx, repo: repo}
	apex := f.asset(&oamdns.FQDN{Name: "example.com"})

	if _, err := repo.CreateEntityProperty(ctx, apex, &oamgen.SimpleProperty{PropertyName: "title",
		PropertyValue: "Example Home", DataSource: "Web-Crawl"}); err != nil {
		t.Fatal(err)
	}

	stored := &review.AssetRef{Type: "FQDN", Field: "name", Value: "example.com"}
	items := []review.ContributedItem{{Kind: review.ContributedProperty, Target: stored, Evidence: "the user",
		Fields: map[string]any{"property_name": "title", "property_value": "Example Home"}}}
	adapter := Adapter{Repo: repo}
	source := review.ContributionSource("test")
	w, err := adapter.WriteContribution(ctx, source, items)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Tags) != 1 || w.Tags[0].Existed {
		t.Fatalf("write = %+v, want one new tag of the contribution's own", w)
	}

	collectors := func() map[string]bool {
		ev, err := adapter.Evidence(ctx, apex.ID, 50)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, e := range ev {
			if e.Kind == "SimpleProperty" {
				got[e.Collector] = true
			}
		}
		return got
	}
	if got := collectors(); len(got) != 2 || !got["Web-Crawl"] || !got[source] {
		t.Fatalf("title collectors = %v, want Web-Crawl and %s", got, source)
	}

	if err := adapter.UndoContribution(ctx, source, w); err != nil {
		t.Fatal(err)
	}
	if got := collectors(); len(got) != 1 || !got["Web-Crawl"] {
		t.Errorf("title collectors after the undo = %v, want only Web-Crawl", got)
	}
}
