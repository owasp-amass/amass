// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// crawledPagesPerHost bounds how many of a host's URLs are read for their
// stored answers. A host's URLs include the links and sitemap pages stored
// for it, not only the pages the crawler fetched (at most its max_pages), so
// the bound is well above max_pages.
const crawledPagesPerHost = 1000

// httpResponseKind is the evidence kind of a stored HTTPResponseProperty:
// the status and kept headers of one answer the crawler had from a URL.
const httpResponseKind = "HTTPResponseProperty"

// crawledResponse is the latest stored answer of one URL on a host.
type crawledResponse struct {
	URL    string
	Path   string
	Status int
	// Header holds the kept response headers, names in lower case.
	Header map[string][]string
	// Login reports a form asking for a password on the page.
	Login bool
}

// joined returns the answer's headers lowercased and joined, as
// evaluateHeaders reads them, with the Set-Cookie values apart.
func (r crawledResponse) joined() (map[string]string, []string) {
	h := map[string]string{}
	var cookies []string
	for k, v := range r.Header {
		if k == "set-cookie" {
			cookies = append(cookies, v...)
			continue
		}
		h[k] = strings.ToLower(strings.TrimSpace(strings.Join(v, " ")))
	}
	return h, cookies
}

// hostResponses returns the latest stored answer of each URL on host (URL
// --domain--> FQDN with an http_response), in path order, and whether URLs
// were left unread past crawledPagesPerHost. It makes no requests.
func hostResponses(ctx context.Context, g graph.Graph, host graph.Asset) ([]crawledResponse, bool) {
	edges, err := g.Edges(ctx, host.ID, "in", "domain", time.Time{})
	if err != nil {
		return nil, false
	}

	var out []crawledResponse
	read := 0
	for _, e := range edges {
		if read >= crawledPagesPerHost {
			return sortedResponses(out), true
		}
		u, err := g.GetAsset(ctx, e.FromID)
		if err != nil || u.Type != "URL" {
			continue
		}
		read++
		if r, ok := urlResponse(ctx, g, u); ok {
			out = append(out, r)
		}
	}
	return sortedResponses(out), false
}

func sortedResponses(rs []crawledResponse) []crawledResponse {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Path != rs[j].Path {
			return rs[i].Path < rs[j].Path
		}
		return rs[i].URL < rs[j].URL
	})
	return rs
}

// urlResponse reads a URL's latest stored answer and whether a login form
// was found on it. A URL with no stored answer gives false.
func urlResponse(ctx context.Context, g graph.Graph, u graph.Asset) (crawledResponse, bool) {
	evidence, err := g.Evidence(ctx, u.ID, 100)
	if err != nil {
		return crawledResponse{}, false
	}

	r := crawledResponse{URL: graph.ContentString(u, "url"), Path: graph.ContentString(u, "path")}
	if r.Path == "" {
		r.Path = "/"
	}
	var latest time.Time
	found := false
	for _, ev := range evidence {
		data, err := json.Marshal(ev.Property)
		if err != nil {
			continue
		}
		var p struct {
			Name    string              `json:"property_name"`
			Status  int                 `json:"status"`
			Headers map[string][]string `json:"headers"`
		}
		if json.Unmarshal(data, &p) != nil {
			continue
		}
		switch {
		case ev.Kind == httpResponseKind && p.Status > 0:
			// several answers are kept when the server's changed; the
			// latest is what it sends now
			if !found || ev.LastSeen.After(latest) {
				latest, found = ev.LastSeen, true
				r.Status = p.Status
				r.Header = map[string][]string{}
				for k, v := range p.Headers {
					lk := strings.ToLower(k)
					r.Header[lk] = append(r.Header[lk], v...)
				}
			}
		case p.Name == semantics.LoginFormProperty:
			r.Login = true
		}
	}
	return r, found
}
