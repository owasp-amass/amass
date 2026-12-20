// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
)

// Heavier is a heavier web crawler, one that reads a site in a browser, that
// takes sites off the built-in crawler's hands (the CROWler plugin). The
// built-in crawler stays the default: it reads the home page of every site
// itself, for the same-site check and an answer no browser shaped, hands
// the rest of the site to the heavier crawler only when that is ready, and
// crawls the site itself whenever the heavier crawler does not take it or
// gives it back.
type Heavier interface {
	// Ready reports whether the event's session names the heavier crawler
	// and it can be given sites now. It is asked before each site, so it
	// answers from what it already knows.
	Ready(e *et.Event) bool
	// Take gives the heavier crawler a site whose home page answered, and
	// reports whether it took it. A site it took and cannot crawl after all
	// is given back with back, once, saying why; the built-in crawler then
	// crawls it.
	Take(e *et.Event, site Site, back func(why string)) bool
}

// Site is a site handed to the heavier crawler.
type Site struct {
	Host string
	// NoRobots is set when the site has no robots.txt: its origin answered
	// the request for one with a 4xx, which leaves everything allowed. The
	// heavier crawler then has no policy to fetch for itself.
	NoRobots bool
}

var (
	heavierMu sync.RWMutex
	heavier   Heavier
)

// SetHeavier names the heavier crawler the built-in crawler hands sites to;
// nil names none.
func SetHeavier(h Heavier) {
	heavierMu.Lock()
	defer heavierMu.Unlock()
	heavier = h
}

func theHeavier() Heavier {
	heavierMu.RLock()
	defer heavierMu.RUnlock()
	return heavier
}

// PageURL returns a page's URL in the form the crawl stores and compares
// pages by: an http(s) URL without its fragment, with the scheme and host in
// lower case and the scheme's default port dropped. Any other text gives "".
func PageURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return normalize(u)
}

// Rendered is a page another crawler read in a browser. Only the URL is
// required; what the crawler does not give is left empty and is not stored.
type Rendered struct {
	URL string
	// Title is the page's title as the crawler gives it; without one, the
	// title in HTML is used.
	Title string
	// ContentType is the answer's media type, or a kind of the crawler's
	// own, which is not stored.
	ContentType string
	// HTML is the page as the browser built it. It is read as the built-in
	// crawler reads a page it fetched: for the page's links, scripts, forms,
	// contact details, generator, canonical URL and fingerprints.
	HTML []byte
	// Status and Headers are the answer the browser got for the page; a
	// Status of 0 is an answer that is not known.
	Status  int
	Headers map[string][]string
	// Links are URLs the page links to that the crawler found itself, added
	// to those HTML gives.
	Links []string
	// Calls are the addresses the page asked for data while the browser ran
	// it (its scripts' own requests), and Scripts the scripts the browser
	// loaded for it, whether the HTML names them or another script added
	// them. Neither is in a page's HTML as a server sends it. A call is
	// stored as a link of the page without its query, a script as one of
	// its scripts.
	Calls   []string
	Scripts []string
	// Libraries are the client-side libraries the page was running, each
	// with the version it reported of itself there.
	Libraries []Library
}

// Library is a client-side library found running in a page: its key, as
// product_fingerprints.json names it, and the version it reported.
type Library struct {
	Key     string
	Version string
}

// maxPageLibraries bounds the libraries stored of one page.
const maxPageLibraries = 50

// Stored counts what a Recorder stored: the pages (Files), the links they
// hold, the answers (status and headers), the pages whose HTML was read, and
// the calls the pages made that were taken as links, the libraries found
// running in them, and Products the products and releases linked to the
// site's service as the software the pages name. Challenged counts the pages left out because
// the answer was a challenge sent in their place.
type Stored struct {
	Pages      int
	Links      int
	Answers    int
	Read       int
	Calls      int
	Libraries  int
	Products   int
	Challenged int
	// CallsRead and ScriptsRead count the calls and the scripts whose
	// answers ReadCalls read.
	CallsRead   int
	ScriptsRead int
}

// Recorder stores the pages another crawler read of one host's site as the
// built-in crawler stores its own, by the same code and within the same
// limits (crawler.json), under that crawler's name. What the other crawler
// does not give is not stored: a page without a known answer gets no
// HTTPResponseProperty, and one without HTML only its title and links.
type Recorder struct {
	s                                  *store
	read, calls, libraries, challenged int
}

// NewRecorder returns a recorder of host's pages for the event's session,
// stored as found by src.
func NewRecorder(e *et.Event, name string, src *et.Source, host string) *Recorder {
	rules := semantics.Crawler()
	return &Recorder{s: newStore(e, &plugin{name: name, source: src, rules: rules,
		volatile: rules.VolatileHeaderSet()}, strings.ToLower(host))}
}

// Page stores a page, and reports whether it stored anything of it: a page
// of another host, or one whose URL is not stored (too long, not an http(s)
// URL), is left out. A page whose known answer is not a 200 is stored as its
// answer alone, as the built-in crawler stores one. A page whose answer is a
// challenge that the site's protection sent in its place (crawler.json
// challenge_headers) is not the page: nothing of it is stored.
func (r *Recorder) Page(ctx context.Context, rp Rendered) bool {
	s := r.s
	// the page's URL in the form the built-in crawler stores its own
	rp.URL = PageURL(rp.URL)
	u := support.RawURLToOAM(rp.URL)
	if u == nil || s.tooLong(rp.URL) || strings.ToLower(u.Host) != s.host {
		return false
	}
	if s.p.rules.Challenged(rp.Headers) {
		r.challenged++
		return false
	}

	var urlent *dbt.Entity
	if rp.Status != 0 {
		urlent = s.response(ctx, rp.URL, s.host, rp.Status, rp.Headers)
	} else {
		urlent = support.StoreHostFile(ctx, s.e.Session, rp.URL, s.host, s.p.source)
	}
	if urlent == nil || (rp.Status != 0 && rp.Status != 200) {
		return urlent != nil
	}

	pg := Page{URL: rp.URL, Status: rp.Status, Title: strings.Join(strings.Fields(rp.Title), " "),
		Headers: rp.Headers}
	// a media type only: the other crawler may name a kind of its own
	known := strings.Contains(semantics.MediaType(rp.ContentType), "/")
	if known {
		pg.ContentType = rp.ContentType
	}
	// HTML is read within the built-in crawler's own limits: a page of a
	// type it reads for links, no longer than it reads
	if n := int64(len(rp.HTML)); n > 0 && n <= s.p.rules.MaxBytes && (!known || s.p.rules.ReadsPage(rp.ContentType)) {
		parsePage(rp.URL, rp.HTML, s.p.rules.MaxPageLinks, &pg)
		pg.Body = rp.HTML
		r.read++
	}
	// the crawler's own links, the page's calls and the scripts loaded for
	// it, in the form the page's are compared in, each once
	if base, err := url.Parse(rp.URL); err == nil {
		seen := make(map[string]bool, len(pg.Links)+len(pg.Scripts))
		for _, l := range pg.Links {
			seen[l] = true
		}
		for _, l := range pg.Scripts {
			seen[l] = true
		}
		add := func(to []string, raw string, query bool) []string {
			l := resolve(base, raw)
			if !query {
				l, _, _ = strings.Cut(l, "?")
			}
			if l == "" || seen[l] || len(to) >= s.p.rules.MaxPageLinks {
				return to
			}
			seen[l] = true
			return append(to, l)
		}
		for _, l := range rp.Scripts {
			pg.Scripts = add(pg.Scripts, l, true)
		}
		// the calls before the crawler's links: the first of a page's links
		// are the ones stored
		var calls []string
		for _, l := range rp.Calls {
			calls = add(calls, l, false)
			s.noteCall(resolve(base, l))
		}
		for _, l := range rp.Links {
			pg.Links = add(pg.Links, l, true)
		}
		r.calls += len(calls)
		pg.Links = append(calls, pg.Links...)
	}
	// the libraries the page was running, each once, as the property holds
	// them; what is not a key and a version is left out
	for _, l := range rp.Libraries {
		if v, ok := semantics.LibraryValue(l.Key, l.Version); ok && !slices.Contains(pg.Libraries, v) &&
			len(pg.Libraries) < maxPageLibraries {
			pg.Libraries = append(pg.Libraries, v)
		}
	}
	if !s.content(ctx, urlent, pg) {
		return false
	}
	r.libraries += len(pg.Libraries)
	return true
}

// Screenshot marks a stored page with the image a browser took of it: the
// name of its file in the folder the crawler writes its screenshots to.
// It reports whether the page was marked: a name that is no screenshot's
// file name (semantics.ScreenshotFile), and a page of another host, are not.
func (r *Recorder) Screenshot(ctx context.Context, pageURL, name string) bool {
	s := r.s
	raw := PageURL(pageURL)
	u := support.RawURLToOAM(raw)
	if u == nil || !semantics.ScreenshotFile(name) || s.tooLong(raw) || strings.ToLower(u.Host) != s.host {
		return false
	}
	urlent := support.StoreHostFile(ctx, s.e.Session, raw, s.host, s.p.source)
	if urlent == nil {
		return false
	}
	support.AddProperty(ctx, s.e.Session, urlent, semantics.ScreenshotProperty, name, s.p.source)
	return true
}

// Done hands on what the pages named, the hosts in scope, the email
// addresses and the documents on them, and returns what was stored.
func (r *Recorder) Done() Stored {
	r.s.dispatch()
	return Stored{Pages: r.s.pages, Links: r.s.links, Answers: r.s.answers, Read: r.read, Calls: r.calls,
		Libraries: r.libraries, Products: r.s.products, Challenged: r.challenged, CallsRead: r.s.callsRead,
		ScriptsRead: r.s.scriptsRead}
}
