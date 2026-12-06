// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// crawledPagesPerHost bounds how many of a host's URLs are read for their
// stored answers (lens.json crawled.pages_per_host). A host's URLs include
// the links and sitemap pages stored for it, not only the pages the crawler
// fetched (at most its max_pages), so the bound is well above max_pages.
func crawledPagesPerHost() int { return loadLensRules().Crawled.PagesPerHost }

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
	// Generator is what the page names as the software that generated it
	// (the crawler's generator property), or "".
	Generator string
	// SameAs is the home page URL of the host whose site this host's home
	// page repeats (a catch-all virtual host), from the crawler's
	// same_site_as property.
	SameAs string
	// Forms are the page's forms as method and action ("POST https://...",
	// the crawler's form property), and Unpinned the scripts it loads from
	// another registered domain without an integrity hash (its
	// unpinned_script property), each sorted.
	Forms    []string
	Unpinned []string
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

// crawledProductPages bounds how many of a host's URLs are read for the
// software their answers name (lens.json crawled.product_pages): a site's
// servers name themselves on nearly every answer, so a sample finds them.
func crawledProductPages() int { return loadLensRules().Crawled.ProductPages }

// hostResponses returns the latest stored answer of each URL on host (URL
// --domain--> FQDN with an http_response), in path order, and whether URLs
// were left unread past limit. It makes no requests.
func hostResponses(ctx context.Context, g graph.Graph, host graph.Asset, limit int) ([]crawledResponse, bool) {
	edges, err := g.Edges(ctx, host.ID, "in", "domain", time.Time{})
	if err != nil {
		return nil, false
	}

	var out []crawledResponse
	read := 0
	for _, e := range edges {
		if read >= limit {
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
			Value   string              `json:"property_value"`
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
		case p.Name == semantics.SameSiteProperty && p.Value != "":
			r.SameAs = p.Value
		case p.Name == semantics.GeneratorProperty && p.Value != "":
			r.Generator = p.Value
		case p.Name == semantics.FormProperty && p.Value != "":
			graph.AddUnique(&r.Forms, p.Value)
		case p.Name == semantics.UnpinnedScriptProperty && p.Value != "":
			graph.AddUnique(&r.Unpinned, p.Value)
		}
	}
	sort.Strings(r.Forms)
	sort.Strings(r.Unpinned)
	return r, found
}

// CrawledSoftware is the software the stored answers of one host's crawled
// pages name in their headers, by the fingerprint catalog, and as their
// generator: servers and
// frameworks a page names that the service probes of its host may not
// have seen (another path's application server, a CMS's generator header).
type CrawledSoftware struct {
	Host string `json:"host"`
	// Answers counts the answers read, at most crawledProductPages.
	Answers    int                 `json:"answers"`
	Identified []IdentifiedProduct `json:"identified"`
	// Unsupported are identified products in release lines their makers
	// no longer support (software_lifecycle.json).
	Unsupported []UnsupportedRelease `json:"unsupported,omitempty"`
}

// crawledSoftware returns the software a host's crawled answers name, one
// entry per product and version, and false when none is named.
func crawledSoftware(ctx context.Context, g graph.Graph, host graph.Asset) (CrawledSoftware, bool) {
	pages, _ := hostResponses(ctx, g, host, crawledProductPages())
	out := CrawledSoftware{Host: graph.FQDNName(host), Answers: len(pages)}
	seen := map[string]bool{}
	for _, r := range pages {
		for _, p := range r.products() {
			if k := p.Product + "|" + p.Version; !seen[k] {
				seen[k] = true
				out.Identified = append(out.Identified, p)
			}
		}
	}
	// a versioned product makes the same product unversioned redundant
	out.Identified = slices.DeleteFunc(out.Identified, func(p IdentifiedProduct) bool {
		return p.Version == "" && slices.ContainsFunc(out.Identified, func(o IdentifiedProduct) bool {
			return o.Product == p.Product && o.Version != ""
		})
	})
	for _, p := range out.Identified {
		if u, ok := unsupportedRelease(p); ok {
			out.Unsupported = append(out.Unsupported, u)
		}
	}
	return out, len(out.Identified) > 0
}

// exposureLoginPages is the exposure.json class of login and administration
// pages, which crawled pages with a password form join.
const exposureLoginPages = "login_pages"

// crawledLogin is a crawled page with a password form and the software its
// answer names.
type crawledLogin struct {
	URL      string
	Products []string
}

func (l crawledLogin) label() string {
	out := maskURL(l.URL) + " (password form"
	if len(l.Products) > 0 {
		out += "; " + strings.Join(l.Products, ", ")
	}
	return out + ")"
}

// crawledLogins returns host's crawled pages answered 200 with a password
// form (the crawler's login_form property), one per path.
func crawledLogins(ctx context.Context, g graph.Graph, host graph.Asset) []crawledLogin {
	pages, _ := hostResponses(ctx, g, host, crawledPagesPerHost())
	var out []crawledLogin
	paths := map[string]bool{}
	for _, r := range pages {
		if !r.Login || r.Status != 200 || paths[r.Path] {
			continue
		}
		paths[r.Path] = true
		l := crawledLogin{URL: r.URL}
		for _, p := range r.products() {
			graph.AddUnique(&l.Products, p.Label())
		}
		out = append(out, l)
	}
	return out
}

// plaintextForms returns the forms of a host's crawled pages that submit
// over plain HTTP, each once, as the page's URL and the form (its action's
// query values hidden).
func plaintextForms(ctx context.Context, g graph.Graph, host graph.Asset) []string {
	pages, _ := hostResponses(ctx, g, host, crawledPagesPerHost())
	var out []string
	seen := map[string]bool{}
	for _, r := range pages {
		if r.Status != 200 {
			continue
		}
		for _, f := range r.Forms {
			if _, plain := formRisks(f, r.URL, nil); !plain || seen[f] {
				continue
			}
			seen[f] = true
			out = append(out, maskQuery(r.URL)+": "+maskForm(f))
		}
	}
	return out
}

// products returns the software the crawled answer names: what the
// fingerprint catalog reads in its headers, and what the page names as its
// generator.
func (r crawledResponse) products() []IdentifiedProduct {
	out := identifyProductsIn("", "", r.Header)
	if p, ok := generatorProduct(r.Generator); ok {
		out = append(out, p)
	}
	return out
}

// generatorSource is where a page's generator is defined: free-form text
// that names one of the software packages that generated the document.
const generatorSource = "https://html.spec.whatwg.org/multipage/semantics.html#meta-generator"

// generatorVersion is a version as generators write one: digits and dots,
// with or without a leading v.
var generatorVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)$`)

// maxGeneratorName bounds a product name read from a generator; longer text
// is a sentence, not a name.
const maxGeneratorName = 40

// generatorProduct reads the product a page names as its generator: the
// words before its version, or before a dash or a parenthesis when it gives
// none ("Example CMS 4.2 (https://cms.example)" is Example CMS, version
// 4.2). The page states it, so it is what the site says of itself, not a
// fingerprint: the evidence is the generator as written.
func generatorProduct(generator string) (IdentifiedProduct, bool) {
	var name []string
	version := ""
	for _, word := range strings.Fields(generator) {
		if m := generatorVersion.FindStringSubmatch(strings.TrimRight(word, ",;")); m != nil {
			version = m[1]
			break
		}
		if word == "-" || word == "|" || strings.HasPrefix(word, "(") {
			break
		}
		name = append(name, word)
	}

	product := strings.TrimRight(strings.Join(name, " "), " ,;:-")
	if product == "" || len(product) > maxGeneratorName {
		return IdentifiedProduct{}, false
	}
	return IdentifiedProduct{Product: product, Version: version, Evidence: generator, Source: generatorSource}, true
}
