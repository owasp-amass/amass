// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// crawledHome judges a host's posture from the crawler's stored answer of
// its HTTPS home page, as a web service's would be judged, for a host with
// no web service headers stored. It reports false when no such answer is
// stored.
func crawledHome(host string, pages []crawledResponse, ownDomains map[string]bool) (ServiceHeaders, []headerGap, bool) {
	for _, r := range pages {
		if r.Path != "/" || !strings.HasPrefix(r.URL, "https://") {
			continue
		}
		var redirect graph.Asset
		if r.Status >= 300 && r.Status < 400 {
			var loc string
			if l := r.Header["location"]; len(l) > 0 {
				loc = l[0]
			}
			if to := absoluteURL(r.URL, loc); to != "" {
				u, _ := url.Parse(to)
				redirect = graph.Asset{ID: to, Type: "URL",
					Content: map[string]any{"url": to, "host": strings.ToLower(u.Hostname())}}
			}
		}
		sh := ServiceHeaders{Host: host, HTTPS: true, FromCrawl: true,
			RedirectsTo: maskQuery(graph.ContentString(redirect, "url"))}
		gaps := evaluateHeaders(r.httpAnswer, true, redirect.ID != "")
		gaps = append(gaps, redirectGaps(true, redirect, ownDomains)...)
		for _, f := range gaps {
			if f.header != "" {
				sh.Missing = append(sh.Missing, f.header)
			}
		}
		sort.Strings(sh.Missing)
		return sh, gaps, true
	}
	return ServiceHeaders{}, nil, false
}

// crawledSite reads what a host's crawled answers show: the paths that set a
// cookie without its flags, the sign-in pages missing HSTS, a CSP or
// clickjacking protection, and the software the headers name.
func crawledSite(host string, pages []crawledResponse, partial bool, ownDomains map[string]bool) (CrawledSite,
	[]headerGap) {
	site := CrawledSite{Host: host, Answers: len(pages), Partial: partial}
	products := map[string]bool{}
	logins := map[string]bool{}
	// the first page each script and form was found on
	var unpinnedOn, offSiteOn, plainOn string
	for _, r := range pages {
		if r.Status == 200 {
			if n := len(site.UnpinnedScripts); outsideScripts(r.Unpinned, ownDomains, &site.UnpinnedScripts) {
				site.UnpinnedPages++
				if n == 0 {
					unpinnedOn = r.Path
				}
			}
			for _, f := range r.Forms {
				offSite, plain := formRisks(f, r.URL, ownDomains)
				if offSite && !slices.Contains(site.OffSiteForms, maskForm(f)) {
					site.OffSiteForms = append(site.OffSiteForms, maskForm(f))
					offSiteOn = cmp.Or(offSiteOn, r.Path)
				}
				if plain && !slices.Contains(site.PlaintextForms, maskForm(f)) {
					site.PlaintextForms = append(site.PlaintextForms, maskForm(f))
					plainOn = cmp.Or(plainOn, r.Path)
				}
			}
		}
		// a path is reported once, however many query strings it was
		// crawled with
		if r.insecureCookie() && !slices.Contains(site.InsecureCookies, r.Path) {
			site.InsecureCookies = append(site.InsecureCookies, r.Path)
		}
		if r.Login && r.Status == 200 && !logins[r.Path] {
			logins[r.Path] = true
			var missing []string
			for _, f := range evaluateHeaders(r.httpAnswer, strings.HasPrefix(r.URL, "https://"), false) {
				switch f.kind {
				case HeaderNoHSTS, HeaderNoCSP, HeaderNoFrameGuard:
					missing = append(missing, f.header)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				site.LoginPages = append(site.LoginPages, LoginPage{Path: r.Path, Missing: missing})
			}
		}
		for _, p := range r.products() {
			products[p.Label()] = true
		}
	}
	site.Products = sortedKeys(products)

	var gaps []headerGap
	if n := len(site.InsecureCookies); n > 0 {
		gaps = append(gaps, headerGap{HeaderInsecureCookie, "", fmt.Sprintf(
			"a Set-Cookie on %d crawled page(s), such as %s, is missing the Secure or HttpOnly flag",
			n, site.InsecureCookies[0])})
	}
	for _, lp := range site.LoginPages {
		gaps = append(gaps, headerGap{HeaderLoginUnhardened, "", fmt.Sprintf("the sign-in page %s lacks %s",
			lp.Path, strings.Join(lp.Missing, ", "))})
	}
	sort.Strings(site.UnpinnedScripts)
	if n := len(site.UnpinnedScripts); n > 0 {
		gaps = append(gaps, headerGap{HeaderUnpinnedScript, "", fmt.Sprintf(
			"%d crawled page(s), such as %s, load %d script(s) from other sites without an integrity hash, "+
				"such as %s", site.UnpinnedPages, unpinnedOn, n, site.UnpinnedScripts[0])})
	}
	if n := len(site.OffSiteForms); n > 0 {
		gaps = append(gaps, headerGap{HeaderFormOffSite, "", fmt.Sprintf(
			"%d form(s) post outside the organization's domains, such as one on %s (%s)", n, offSiteOn,
			site.OffSiteForms[0])})
	}
	if n := len(site.PlaintextForms); n > 0 {
		gaps = append(gaps, headerGap{HeaderFormPlaintext, "", fmt.Sprintf(
			"%d form(s) submit over plain HTTP, such as one on %s (%s)", n, plainOn, site.PlaintextForms[0])})
	}
	return site, gaps
}

// outsideScripts adds to list the scripts of unpinned served from outside
// the organization's registered domains, and reports whether there was one.
func outsideScripts(unpinned []string, ownDomains map[string]bool, list *[]string) bool {
	found := false
	for _, raw := range unpinned {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if dom := graph.RegisteredDomain(strings.ToLower(u.Hostname())); dom != "" && !ownDomains[dom] {
			graph.AddUnique(list, raw)
			found = true
		}
	}
	return found
}

// maskForm is a stored form ("METHOD action") with the values of its
// action's query parameters hidden (maskQuery).
func maskForm(form string) string {
	method, action, ok := strings.Cut(form, " ")
	if !ok {
		return maskQuery(form)
	}
	return method + " " + maskQuery(action)
}

// formRisks reads a stored form ("METHOD action") on the page at pageURL:
// whether it posts outside the organization's registered domains, and
// whether it submits over plain HTTP.
func formRisks(form, pageURL string, ownDomains map[string]bool) (offSite, plaintext bool) {
	_, action, ok := strings.Cut(form, " ")
	if !ok {
		return false, false
	}
	u, err := url.Parse(action)
	if err != nil || u.Hostname() == "" {
		return false, false
	}
	dom := graph.RegisteredDomain(strings.ToLower(u.Hostname()))
	page := ""
	if p, err := url.Parse(pageURL); err == nil {
		page = graph.RegisteredDomain(strings.ToLower(p.Hostname()))
	}
	offSite = dom != "" && dom != page && !ownDomains[dom]
	return offSite, strings.EqualFold(u.Scheme, "http")
}

// absoluteURL resolves a Location against the URL that answered with it.
func absoluteURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil || strings.TrimSpace(ref) == "" {
		return ""
	}
	u, err := b.Parse(strings.TrimSpace(ref))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return u.String()
}
