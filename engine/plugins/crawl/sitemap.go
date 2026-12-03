// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net/url"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// sitemapSeeds returns the pages on host's origin that its sitemaps list, as
// the web files' Robots-Sitemaps plugin stored them before the crawl (it
// reads the same Service earlier in the pipeline): robots.txt --sitemap-->
// sitemap, an index's --sitemap--> sitemap one level, and sitemap --page-->
// URL. The default sitemap path is read too, for a robots.txt that names
// none. At most max_sitemap_seeds pages are returned, in the order stored.
// Nothing is fetched here; the crawl fetches the pages its robots rules
// allow.
func (c *plugin) sitemapSeeds(ctx context.Context, e *et.Event, host string) []string {
	if c.rules.MaxSitemapSeeds == 0 {
		return nil
	}
	cat := semantics.WebFilesCatalog()
	origin := "https://" + host

	var maps []*dbt.Entity
	seen := map[string]bool{}
	addMap := func(ent *dbt.Entity) {
		if ent != nil && !seen[ent.ID] {
			seen[ent.ID] = true
			maps = append(maps, ent)
		}
	}
	if robots := c.urlEntity(ctx, e, origin+cat.Robots.Path); robots != nil {
		for _, m := range c.targets(ctx, e, robots, "sitemap") {
			addMap(m)
		}
	}
	addMap(c.urlEntity(ctx, e, origin+cat.Sitemaps.DefaultPath))
	// an index's sitemaps, one level, as the robots plugin reads them
	for _, m := range append([]*dbt.Entity{}, maps...) {
		for _, child := range c.targets(ctx, e, m, "sitemap") {
			addMap(child)
		}
	}

	var out []string
	listed := map[string]bool{}
	for _, m := range maps {
		for _, p := range c.targets(ctx, e, m, "page") {
			u, ok := p.Asset.(*oamurl.URL)
			if !ok || listed[u.Raw] {
				continue
			}
			pu, err := url.Parse(u.Raw)
			if err != nil || pu.Scheme != "https" || !strings.EqualFold(pu.Host, host) {
				continue
			}
			listed[u.Raw] = true
			out = append(out, u.Raw)
			if len(out) >= c.rules.MaxSitemapSeeds {
				return out
			}
		}
	}
	return out
}

// urlEntity returns the stored URL entity for raw, or nil.
func (c *plugin) urlEntity(ctx context.Context, e *et.Event, raw string) *dbt.Entity {
	ents, err := e.Session.DB().FindEntitiesByContent(ctx, oam.URL, time.Time{}, 1, dbt.ContentFilters{"url": raw})
	if err != nil || len(ents) == 0 {
		return nil
	}
	return ents[0]
}

// targets returns the entities from's label edges reach.
func (c *plugin) targets(ctx context.Context, e *et.Event, from *dbt.Entity, label string) []*dbt.Entity {
	edges, err := e.Session.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	if err != nil {
		return nil
	}
	// one read for all of them, not one for each link of the page
	ends := amassdb.EdgeEnds(ctx, e.Session.DB(), edges, false)
	var out []*dbt.Entity
	for _, edge := range edges {
		if ent := ends[edge.ToEntity.ID]; ent != nil {
			out = append(out, ent)
		}
	}
	return out
}
