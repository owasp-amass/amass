// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
)

// snapshotYearsAgo are how far back the domain's archived homepage is read
// for analytics identifiers. A site often drops an identifier when it
// redesigns while its other sites keep it; an archived copy still shows the
// identifier the organization used. Older copies are not read: the further
// back, the likelier the domain had another owner.
var snapshotYearsAgo = []int{1, 3, 5}

// snapshotTimeout bounds one archived page request.
const snapshotTimeout = time.Minute

// analytics reads the domain's homepage as the Wayback Machine archived it
// snapshotYearsAgo, and stores each analytics or tag identifier found as a
// fingerprint of the homepage URL, the way a live page's are stored, so the
// ownership lens can match the identifier on pages the organization does not
// yet own. The archive serves the capture nearest the date asked for; id_
// asks for the page as captured, without the archive's toolbar or rewritten
// links. A refused or failed page is skipped.
func (w *wayback) analytics(ctx context.Context, e *et.Event, domain string) int {
	home := "https://" + domain + "/"

	seen := map[string]bool{}
	var ids, links, notices, orgNames []string
	linked := map[string]bool{}
	for _, years := range snapshotYearsAgo {
		ts := time.Now().UTC().AddDate(-years, 0, 0).Format("20060102") + "000000"
		resp, err := request(ctx, e, w.rlimit, w.backoff, snapshotTimeout, w.SnapshotURL+ts+"id_/"+home)
		if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
			continue
		}

		for _, id := range fingerprint.AnalyticsIDs(resp.Body) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		for _, l := range offsiteLinks(home, domain, resp.Body) {
			if !linked[l] && len(links) < homepageLinks {
				linked[l] = true
				links = append(links, l)
			}
		}
		// who the newest capture that says so names as its publisher
		if len(notices) == 0 && len(orgNames) == 0 {
			notices, orgNames = fingerprint.PageNotices(resp.Body)
		}
	}
	if len(ids) == 0 && len(links) == 0 && len(notices) == 0 && len(orgNames) == 0 {
		return 0
	}

	wctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	u := support.RawURLToOAM(home)
	if u == nil {
		return 0
	}
	urlEnt, err := support.CreateAsset(wctx, e.Session, u, w.source)
	if err != nil || urlEnt == nil {
		return 0
	}
	if dom, err := support.CreateAsset(wctx, e.Session, &oamdns.FQDN{Name: domain},
		w.source); err == nil && dom != nil {
		support.Link(wctx, e.Session, urlEnt, "domain", dom, w.source)
	}

	var stored int
	for _, id := range ids {
		if support.StoreFingerprint(e, urlEnt, w.source, fingerprint.AnalyticsID, id) {
			stored++
		}
	}
	w.storeHomepage(wctx, e, urlEnt, home, links, notices, orgNames)
	return stored
}

// homepageLinks is the most links to other registered domains kept from the
// archived homepages of one domain.
const homepageLinks = 100

// offsiteLinks are the links of an archived homepage to other registered
// domains: the sites the organization's homepage sends visitors to, which a
// passive run otherwise never reads, since it does not fetch the site.
func offsiteLinks(home, domain, body string) []string {
	var out []string
	for _, l := range support.PageLinks(home, body, 4*homepageLinks) {
		u, err := url.Parse(l)
		if err != nil {
			continue
		}
		if reg := graph.RegisteredDomain(strings.ToLower(u.Hostname())); reg != "" && reg != domain {
			out = append(out, l)
		}
	}
	return out
}

// storeHomepage stores what the archived homepage links to the way the crawl
// stores a page's links (URL --file--> File --contains--> URL), so the
// related-domains lens reads a homepage's links alike, crawled or archived,
// and the publisher it names (its copyright notices and schema.org
// Organization names) as properties of the File.
func (w *wayback) storeHomepage(ctx context.Context, e *et.Event, urlEnt *dbt.Entity, home string,
	links, notices, orgNames []string) {
	if len(links) == 0 && len(notices) == 0 && len(orgNames) == 0 {
		return
	}
	file := &oamfile.File{URL: home, Name: "/", Type: semantics.MediaType("text/html")}
	fent := support.LinkAsset(ctx, e.Session, urlEnt, "file", file, w.source)
	if fent == nil {
		return
	}
	for _, n := range notices {
		support.AddProperty(ctx, e.Session, fent, fingerprint.PropCopyrightNotice, n, w.source)
	}
	for _, n := range orgNames {
		support.AddProperty(ctx, e.Session, fent, fingerprint.PropSchemaOrgName, n, w.source)
	}
	for _, l := range links {
		if u := support.RawURLToOAM(l); u != nil {
			_ = support.LinkAsset(ctx, e.Session, fent, "contains", u, w.source)
		}
	}
}
