// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// fresh reports the stored links of a page read since (its URL->File TTL):
// the URLs its stored File holds, or the URL its stored redirect names. The
// crawl walks such a page instead of fetching it.
func (c *plugin) fresh(ctx context.Context, e *et.Event, s *store, raw string, since time.Time) ([]string, bool) {
	ent := c.urlEntity(ctx, e, raw)
	if ent == nil || !support.AssetMonitoredWithinTTL(e.Session, ent, c.source, since) {
		return nil, false
	}

	var links []string
	for _, f := range c.targets(ctx, e, ent, "file") {
		for _, l := range c.targets(ctx, e, f, "contains") {
			if u, ok := l.Asset.(*oamurl.URL); ok {
				links = append(links, u.Raw)
			}
		}
	}
	if len(links) == 0 {
		if loc := c.storedRedirect(ctx, e, ent, raw); loc != "" {
			links = append(links, loc)
		}
	}
	s.walked++
	return links, true
}

// storedRedirect returns the URL the latest stored answer of a URL redirects
// to, resolved against it, or "".
func (c *plugin) storedRedirect(ctx context.Context, e *et.Event, ent *dbt.Entity, raw string) string {
	tags, err := e.Session.DB().FindEntityTags(ctx, ent, time.Time{}, "http_response")
	if err != nil {
		return ""
	}
	var latest time.Time
	var loc string
	for _, t := range tags {
		r, ok := t.Property.(*oamurl.HTTPResponseProperty)
		if !ok || r.StatusCode < 300 || r.StatusCode >= 400 || len(r.Headers["Location"]) == 0 || t.LastSeen.Before(latest) {
			continue
		}
		latest, loc = t.LastSeen, r.Headers["Location"][0]
	}
	if base, err := url.Parse(raw); err == nil && loc != "" {
		return resolve(base, loc)
	}
	return ""
}

// skips reports whether a path is not fetched as a page: a static file (the
// web files' sitemaps skip_extensions) or a document, which the document
// collector reads.
func skips(p string) bool {
	if semantics.WebFilesCatalog().Sitemaps.SkipsPage(p) {
		return true
	}
	_, doc := semantics.Documents().DocumentFor(p)
	return doc
}

// fetcher GETs URLs on host with the session's probe client, paced like the
// other probes to the host, without following redirects.
func (c *plugin) fetcher(e *et.Event, host string) Fetcher {
	client := support.NoRedirects(e.Session.Clients().Probe)

	return func(ctx context.Context, u string, maxBytes int64) (*Response, error) {
		if err := support.PaceProbe(e, host); err != nil {
			return nil, err
		}
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		rctx, cancel := context.WithTimeout(ctx, amassnet.ActiveTimeout(ctx, 15*time.Second))
		defer cancel()
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", amasshttp.UserAgent)
		req.Header.Set("Accept", amasshttp.Accept)
		req.Header.Set("Accept-Language", amasshttp.AcceptLang)

		start := time.Now()
		resp, err := client.Do(req)
		support.RecordProbe(e, host, err, time.Since(start))
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		r := &Response{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"),
			Location: strings.TrimSpace(resp.Header.Get("Location")), Header: resp.Header, Body: body}
		if int64(len(body)) > maxBytes {
			r.Body, r.Truncated = body[:maxBytes], true
		}
		return r, nil
	}
}
