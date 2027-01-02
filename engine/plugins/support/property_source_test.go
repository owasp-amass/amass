// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// A property carries the collector that stored it: the same name and value
// from two collectors are two tags, and one collector storing it again is
// still one.
func TestAddPropertyIsOnePerCollector(t *testing.T) {
	sess := plugintest.NewSession(t)
	ctx := context.Background()
	ent := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	crawl := &et.Source{Name: "Web-Crawl", Confidence: 90}
	manifest := &et.Source{Name: "Web-App-Manifest", Confidence: 90}

	first := AddProperty(ctx, sess, ent, "title", "Example Home", crawl)
	again := AddProperty(ctx, sess, ent, "title", "Example Home", crawl)
	other := AddProperty(ctx, sess, ent, "title", "Example Home", manifest)
	if first == "" || again != first || other == "" || other == first {
		t.Fatalf("tags = %q, %q, %q: want the crawl's once and the manifest's beside it", first, again, other)
	}

	tags, err := sess.DB().FindEntityTags(ctx, ent, time.Time{}, "title")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SimpleProperty); ok {
			got[p.DataSource] = true
		}
	}
	if len(tags) != 2 || !got["Web-Crawl"] || !got["Web-App-Manifest"] {
		t.Errorf("title tags = %d from %v, want one each from Web-Crawl and Web-App-Manifest", len(tags), got)
	}
}
