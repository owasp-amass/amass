// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lookalike

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// A lookalike that copies the organization's site is the likeliest
// impersonation: whoever registered the typo put the organization's pages
// on it. Its homepage is read as the web archive keeps it, which sends
// nothing to the lookalike and works in a passive run too, and in an active
// run as it answers now, with its favicon. The fingerprints of both are
// stored on the homepage's URL (URL --domain--> the lookalike), as the
// probes store a live page's. A fingerprint the organization's own pages or
// services carry too marks a likely clone, which the lookalike lens reports
// and the run logs. The reads take turns on a background lane, so a slow
// archive never holds up the pipeline.

const (
	// snapshotURL is the prefix of an archived page: a timestamp, then id_/
	// and the page's address. The archive serves the capture nearest the
	// timestamp, as captured.
	snapshotURL     = "https://web.archive.org/web/"
	pageMaxBytes    = 4 << 20
	faviconMaxBytes = 1 << 20
	pageTimeout     = time.Minute
)

// msgLikelyClone is the run's line for a lookalike whose homepage carries
// what the organization's own pages carry.
const msgLikelyClone = "lookalike domain copies the organization's site"

// msgLikelyOwn is the line for a lookalike that carries what the
// organization's own pages carry and that a domain in scope sends its DMARC
// reports to: ownership evidence says it is the organization's own (a
// defensive registration), so it is weighed as a related domain, not
// reported as an impersonation.
const msgLikelyOwn = "lookalike domain shares the organization's site and receives its DMARC reports"

// pageLane reads lookalikes' homepages, one at a time, beside the pipeline.
var pageLane = support.NewBackgroundLane("Lookalike pages", 5*time.Minute)

// archiveLimit paces the requests to the web archive: it asks callers to
// keep to about one a second.
var archiveLimit = rate.NewLimiter(rate.Every(time.Second), 1)

// cloneKinds are the fingerprints that mark a likely clone. A shared title
// is stored and shown by the lens, but titles are short and copied.
var cloneKinds = []string{fingerprint.AnalyticsID, fingerprint.FaviconMMH3, fingerprint.BodySHA256}

// readPages queues the reading of a stored lookalike's homepage.
func (l *lookalikes) readPages(e *et.Event, name, imitates string) {
	pageLane.Enqueue(e.Session, name, l.name, "homepage of "+name, func(ctx context.Context) {
		l.pages(ctx, e, name, imitates)
	})
}

// pages reads the lookalike's homepage, archived and, in an active run,
// live, stores its fingerprints and logs it when it copies the
// organization's site.
func (l *lookalikes) pages(ctx context.Context, e *et.Event, name, imitates string) {
	home := "https://" + name + "/"

	var prints []fingerprint.Fingerprint
	archived := support.BulkClient(e)
	ts := time.Now().UTC().Format("20060102150405")
	if body, ok := l.get(ctx, e, archived, snapshotURL+ts+"id_/"+home, pageMaxBytes); ok {
		prints = append(prints, fingerprint.FromHTTP(nil, body)...)
	}
	if icon, ok := l.get(ctx, e, archived, snapshotURL+ts+"id_/"+home+"favicon.ico", faviconMaxBytes); ok {
		prints = appendFavicon(prints, icon)
	}

	if e.Session.Config().Active {
		// the lookalike itself, and a redirect only within its own names
		live := support.ScopedRedirects(e.Session.Clients().Probe,
			func(host string) bool { return within(host, name) },
			func(host string) error { return support.PaceProbe(e, host) })
		if support.PaceProbe(e, name) == nil {
			if body, ok := l.get(ctx, e, live, home, pageMaxBytes); ok {
				prints = append(prints, fingerprint.FromHTTP(nil, body)...)
			}
			if icon, ok := l.get(ctx, e, live, home+"favicon.ico", faviconMaxBytes); ok {
				prints = appendFavicon(prints, icon)
			}
		}
	}
	if len(prints) == 0 || e.Session.Done() {
		return
	}

	shared := l.storePage(ctx, e, name, home, prints)
	if !hasClone(shared) {
		return
	}
	if from := l.reportsFromScope(ctx, e, name); from != "" {
		e.Session.Log().Info(msgLikelyOwn, "domain", name, "imitates", imitates,
			"shares", strings.Join(shared, ","), "dmarc_reports_from", from, slog.Group("plugin", "name", l.name))
		return
	}
	e.Session.Log().Info(msgLikelyClone, "domain", name, "imitates", imitates,
		"shares", strings.Join(shared, ","), slog.Group("plugin", "name", l.name))
}

// get fetches u with the client and returns its body when it answered 200.
// An archive request waits its turn first.
func (l *lookalikes) get(ctx context.Context, e *et.Event, client *http.Client, u string, maxBytes int64) (string,
	bool) {
	if strings.HasPrefix(u, snapshotURL) {
		if err := support.WaitLimit(ctx, archiveLimit); err != nil {
			return "", false
		}
	}
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	rctx, cancel := context.WithTimeout(ctx, amassnet.ActiveTimeout(ctx, pageTimeout))
	defer cancel()
	resp, err := amasshttp.RequestWebPage(rctx, client, &amasshttp.Request{URL: u, MaxBytes: maxBytes, Truncate: true})
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK || resp.Body == "" {
		return "", false
	}
	return resp.Body, true
}

// appendFavicon adds the favicon's hash to prints, when it has one.
func appendFavicon(prints []fingerprint.Fingerprint, icon string) []fingerprint.Fingerprint {
	if h := fingerprint.FaviconHash([]byte(icon)); h != "" {
		prints = append(prints, fingerprint.Fingerprint{Name: fingerprint.FaviconMMH3, Value: h})
	}
	return prints
}

// storePage keeps the homepage's URL, linked to the lookalike, with its
// fingerprints, and returns the kinds of those the organization's own pages
// or services carry too, sorted.
func (l *lookalikes) storePage(ctx context.Context, e *et.Event, name, home string,
	prints []fingerprint.Fingerprint) []string {
	wctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	u := support.RawURLToOAM(home)
	if u == nil {
		return nil
	}
	page, err := support.CreateAsset(wctx, e.Session, u, l.source)
	if err != nil || page == nil {
		return nil
	}
	if dom, err := support.CreateAsset(wctx, e.Session, &oamdns.FQDN{Name: name}, l.source); err == nil && dom != nil {
		support.Link(wctx, e.Session, page, "domain", dom, l.source)
	}

	var shared []string
	for _, p := range prints {
		ident := support.StoreFingerprintEntity(e, page, l.source, p.Name, p.Value)
		if ident != nil && !slices.Contains(shared, p.Name) && l.carriedByOwn(wctx, e, ident, page.ID) {
			shared = append(shared, p.Name)
		}
	}
	sort.Strings(shared)
	return shared
}

// carriedByOwn reports whether a page or service in the session's scope,
// other than the lookalike's page, carries the fingerprint.
func (l *lookalikes) carriedByOwn(ctx context.Context, e *et.Event, ident *dbt.Entity, besides string) bool {
	edges, err := e.Session.DB().IncomingEdges(ctx, ident, time.Time{}, "fingerprint")
	if err != nil {
		return false
	}
	for _, from := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, true) {
		if from.ID == besides || from.Asset == nil {
			continue
		}
		// a page or a service takes the standing of the name it hangs off
		if st := e.Session.Scope().StandingOf(from); st == et.InScope || st == et.StandingAdmitted {
			return true
		}
	}
	return false
}

// reportsFromScope returns a domain in scope whose DMARC record sends its
// reports to the lookalike (domain --dmarc_reports_to--> lookalike), or "".
func (l *lookalikes) reportsFromScope(ctx context.Context, e *et.Event, name string) string {
	ents, err := e.Session.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1,
		dbt.ContentFilters{"name": name})
	if err != nil || len(ents) == 0 {
		return ""
	}
	edges, err := e.Session.DB().IncomingEdges(ctx, ents[0], time.Time{}, "dmarc_reports_to")
	if err != nil {
		return ""
	}
	for _, from := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, true) {
		fq, ok := from.Asset.(*oamdns.FQDN)
		if !ok {
			continue
		}
		if _, conf := e.Session.Scope().IsAssetInScope(fq, 0); conf > 0 {
			return fq.Name
		}
	}
	return ""
}

// hasClone reports whether the shared fingerprint kinds mark a likely clone.
func hasClone(shared []string) bool {
	return slices.ContainsFunc(shared, func(kind string) bool { return slices.Contains(cloneKinds, kind) })
}

// within reports whether host is the name or under it.
func within(host, name string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == name || strings.HasSuffix(host, "."+name)
}
