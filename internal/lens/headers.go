// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// LensHeaders asks how a domain or organization's web services are hardened
// by their HTTP response headers.
const LensHeaders = "headers"

var headersLens = SubjectLens{
	Name:    LensHeaders,
	Command: "headers",
	Description: "Show the HTTP security headers of a domain or organization's sites and crawled pages: HSTS, " +
		"CSP, clickjacking and sniffing protection, cookie flags, redirects, unhardened sign-in pages and the " +
		"software named. Read-only",
	Examples: []string{"Does <domain> set HSTS and a content security policy?",
		"Which of <organization>'s sites set insecure cookies?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindHeaders(ctx, g, schema, root, opts.Limits)
	},
}

// Header finding kinds, most severe first.
const (
	HeaderInsecureCookie  = "insecure_cookie"
	HeaderLoginUnhardened = "login_page_unhardened"
	HeaderNoHTTPSRedirect = "no_https_redirect"
	HeaderNoHSTS          = "no_hsts"
	HeaderNoCSP           = "no_content_security_policy"
	HeaderNoFrameGuard    = "no_clickjacking_protection"
	HeaderNoSniffGuard    = "no_content_type_options"
	HeaderOffSiteRedirect = "redirects_off_site"
	HeaderUnpinnedScript  = "unpinned_third_party_script"
	HeaderFormOffSite     = "form_posts_off_site"
	HeaderFormPlaintext   = "form_over_plain_http"
)

// HeadersReport is the result of the headers lens.
type HeadersReport struct {
	lensBase
	Services []ServiceHeaders `json:"services"`
	// Sites are what the crawler's stored answers show of each host's site.
	Sites    []CrawledSite    `json:"sites,omitempty"`
	Findings []HeadersFinding `json:"findings,omitempty"`
}

// CrawledSite is what the stored answers of one host's crawled URLs show.
type CrawledSite struct {
	Host string `json:"host"`
	// Answers counts the URLs read with a stored answer; Partial reports
	// URLs left unread.
	Answers int  `json:"answers"`
	Partial bool `json:"partial,omitempty"`
	// InsecureCookies are the paths whose answers set a cookie without the
	// Secure or HttpOnly flag.
	InsecureCookies []string `json:"insecure_cookies,omitempty"`
	// LoginPages are the sign-in pages missing hardening headers.
	LoginPages []LoginPage `json:"login_pages,omitempty"`
	// Products are the software the answers' headers name, by the
	// fingerprint catalog.
	Products []string `json:"products,omitempty"`
	// UnpinnedScripts are the scripts from outside the organization's
	// registered domains its pages load without an integrity hash, and
	// UnpinnedPages how many pages load one.
	UnpinnedScripts []string `json:"unpinned_scripts,omitempty"`
	UnpinnedPages   int      `json:"unpinned_pages,omitempty"`
	// OffSiteForms are the forms (method and action) that post outside the
	// organization's registered domains, and PlaintextForms those that
	// submit over plain HTTP.
	OffSiteForms   []string `json:"off_site_forms,omitempty"`
	PlaintextForms []string `json:"plaintext_forms,omitempty"`
}

// LoginPage is a page with a password form and the hardening headers its
// answer lacks.
type LoginPage struct {
	Path    string   `json:"path"`
	Missing []string `json:"missing"`
}

// ServiceHeaders is one web service's hardening posture.
type ServiceHeaders struct {
	Host    string   `json:"host"`
	HTTPS   bool     `json:"https"`
	Missing []string `json:"missing,omitempty"`
	// RedirectsTo is the URL the service redirects to, when it answered with
	// a redirect instead of a page, with the values of its query parameters
	// hidden (maskQuery).
	RedirectsTo string `json:"redirects_to,omitempty"`
	// Platform is the name in another registered domain the host is an
	// alias of (a SaaS platform's), whose server answered.
	Platform string `json:"platform,omitempty"`
	// FromCrawl reports a posture read from the crawler's stored answer of
	// the host's home page, for a host with no web service headers stored.
	FromCrawl bool `json:"from_crawl,omitempty"`
}

// HeadersFinding is a hardening gap on one service.
type HeadersFinding struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Detail   string `json:"detail"`
	Platform string `json:"platform,omitempty"`
}

// FindHeaders reports the HTTP security headers of the web services a domain
// or organization controls, and which hardening headers are missing. It reads
// the response headers already stored on each service; it makes no requests.
func FindHeaders(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (HeadersReport, error) {
	out := HeadersReport{}
	s, err := newScope(ctx, g, schema, root, limits, "headers")
	if err != nil {
		return out, err
	}

	seen := map[string]bool{}
	for _, id := range s.order {
		if s.spent() {
			break
		}

		host := s.owned[id]
		if host.Type != "FQDN" {
			continue
		}
		steps, err := s.w.steps(host)
		if err != nil {
			return out, err
		}
		platform := aliasTarget(ctx, g, host)
		kinds := map[string]bool{} // the host's finding kinds
		judged := false
		for _, st := range steps {
			if !st.forward || st.other.Type != "Service" || seen[st.other.ID] {
				continue
			}
			if graph.ContentString(st.other, "service_type") != "web-service" {
				continue
			}

			headers, cookies := webServiceHeaders(st.other)
			// Only a service whose response was captured can be judged.
			if len(headers) == 0 && len(cookies) == 0 {
				continue
			}
			seen[st.other.ID] = true
			judged = true

			https, redirect, err := s.w.webServiceAnswer(st.other)
			if err != nil {
				return out, err
			}

			sh := ServiceHeaders{Host: graph.FQDNName(host), HTTPS: https,
				RedirectsTo: maskQuery(graph.ContentString(redirect, "url")), Platform: platform}
			gaps := evaluateHeaders(headers, cookies, https, redirect.ID != "")
			gaps = append(gaps, redirectGaps(https, redirect, s.ownDomains)...)
			for _, f := range gaps {
				// Only a missing hardening header names a header; other gaps
				// (an insecure cookie) are reported as findings alone.
				if f.header != "" {
					sh.Missing = append(sh.Missing, f.header)
				}
				out.Findings = append(out.Findings, HeadersFinding{Kind: f.kind, Host: sh.Host, Detail: f.detail,
					Platform: sh.Platform})
				kinds[f.kind] = true
			}
			sort.Strings(sh.Missing)
			out.Services = append(out.Services, sh)
		}

		// A platform's name serves the platform's pages, not the
		// organization's.
		if platform != "" {
			continue
		}
		pages, partial := hostResponses(ctx, g, host, crawledPagesPerHost())
		if len(pages) == 0 {
			continue
		}
		name := graph.FQDNName(host)
		if !judged {
			if sh, gaps, ok := crawledHome(name, pages, s.ownDomains); ok {
				for _, f := range gaps {
					out.Findings = append(out.Findings, HeadersFinding{Kind: f.kind, Host: name, Detail: f.detail})
					kinds[f.kind] = true
				}
				out.Services = append(out.Services, sh)
			}
		}
		site, gaps := crawledSite(name, pages, partial, s.ownDomains)
		for _, f := range gaps {
			if !kinds[f.kind] {
				out.Findings = append(out.Findings, HeadersFinding{Kind: f.kind, Host: name, Detail: f.detail})
			}
		}
		out.Sites = append(out.Sites, site)
	}

	sort.Slice(out.Services, func(i, j int) bool { return out.Services[i].Host < out.Services[j].Host })
	sort.Slice(out.Sites, func(i, j int) bool { return out.Sites[i].Host < out.Sites[j].Host })
	out.lensBase = s.base()
	return out, nil
}

// webServiceAnswer reports whether a service presents a TLS certificate,
// which marks it as HTTPS (so an absent HSTS header counts), and the URL it
// redirects to when it answered with a redirect (Service --redirects_to-->
// URL), or the zero Asset.
func (w *lensWalker) webServiceAnswer(service graph.Asset) (bool, graph.Asset, error) {
	steps, err := w.steps(service)
	if err != nil {
		return false, graph.Asset{}, err
	}
	var https bool
	var redirect graph.Asset
	for _, s := range steps {
		switch {
		case !s.forward:
		case s.edge.Label == "certificate":
			https = true
		case s.edge.Label == "redirects_to" && s.other.Type == "URL":
			redirect = s.other
		}
	}
	return https, redirect, nil
}

// redirectGaps reports a plain-HTTP service that serves its page instead of
// redirecting to HTTPS, and a redirect that leaves the organization's
// registered domains.
func redirectGaps(https bool, redirect graph.Asset, ownDomains map[string]bool) []headerGap {
	if redirect.ID == "" {
		if https {
			return nil
		}
		return []headerGap{{HeaderNoHTTPSRedirect, "",
			"serves its page over plain HTTP instead of redirecting to HTTPS"}}
	}
	target := strings.ToLower(graph.ContentString(redirect, "host"))
	if dom := graph.RegisteredDomain(target); dom != "" && !ownDomains[dom] {
		return []headerGap{{HeaderOffSiteRedirect, "",
			"redirects outside the organization's domains, to " + graph.ContentString(redirect, "url")}}
	}
	return nil
}

// serviceHeaders returns a service's stored response headers, lowercased and
// joined, with the Set-Cookie values returned separately.
func webServiceHeaders(svc graph.Asset) (map[string]string, []string) {
	data, err := json.Marshal(svc.Content)
	if err != nil {
		return nil, nil
	}

	var f struct {
		Attributes map[string][]string `json:"attributes"`
	}
	if json.Unmarshal(data, &f) != nil {
		return nil, nil
	}

	h := map[string]string{}
	var cookies []string
	for key, values := range f.Attributes {
		lk := strings.ToLower(strings.TrimSpace(key))
		if lk == "set-cookie" {
			cookies = append(cookies, values...)
			continue
		}
		h[lk] = strings.ToLower(strings.TrimSpace(strings.Join(values, " ")))
	}
	return h, cookies
}

type headerGap struct {
	kind   string
	header string
	detail string
}

// evaluateHeaders returns the hardening gaps in a service's response headers.
// A redirect answer serves no page, so only its HSTS and cookies are judged.
func evaluateHeaders(h map[string]string, cookies []string, https, redirect bool) []headerGap {
	var out []headerGap
	csp := h["content-security-policy"]

	if !redirect && csp == "" {
		out = append(out, headerGap{HeaderNoCSP, "Content-Security-Policy",
			"no Content-Security-Policy, so the browser applies no script or content restrictions"})
	}
	if !redirect && h["x-content-type-options"] == "" {
		out = append(out, headerGap{HeaderNoSniffGuard, "X-Content-Type-Options",
			"no X-Content-Type-Options: nosniff, so the browser may MIME-sniff responses"})
	}
	if !redirect && h["x-frame-options"] == "" && !strings.Contains(csp, "frame-ancestors") {
		out = append(out, headerGap{HeaderNoFrameGuard, "X-Frame-Options",
			"no X-Frame-Options and no CSP frame-ancestors, so the page can be framed for clickjacking"})
	}
	if https && h["strict-transport-security"] == "" {
		out = append(out, headerGap{HeaderNoHSTS, "Strict-Transport-Security",
			"no HSTS on an HTTPS service, so a browser can be downgraded to plaintext"})
	}
	if insecureCookie(cookies) {
		out = append(out, headerGap{HeaderInsecureCookie, "",
			"a Set-Cookie is missing the Secure or HttpOnly flag"})
	}
	return out
}

// insecureCookie reports whether a Set-Cookie lacks the Secure or HttpOnly
// flag.
func insecureCookie(cookies []string) bool {
	for _, c := range cookies {
		secure, httpOnly := false, false
		for _, part := range strings.Split(c, ";") {
			switch strings.ToLower(strings.TrimSpace(part)) {
			case "secure":
				secure = true
			case "httponly":
				httpOnly = true
			}
		}
		if !secure || !httpOnly {
			return true
		}
	}
	return false
}

// crawledHome judges a host's posture from the crawler's stored answer of
// its HTTPS home page, as a web service's would be judged, for a host with
// no web service headers stored. It reports false when no such answer is
// stored.
func crawledHome(host string, pages []crawledResponse, ownDomains map[string]bool) (ServiceHeaders, []headerGap, bool) {
	for _, r := range pages {
		if r.Path != "/" || !strings.HasPrefix(r.URL, "https://") {
			continue
		}
		h, cookies := r.joined()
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
		gaps := evaluateHeaders(h, cookies, true, redirect.ID != "")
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
		h, cookies := r.joined()
		// a path is reported once, however many query strings it was
		// crawled with
		if insecureCookie(cookies) && !slices.Contains(site.InsecureCookies, r.Path) {
			site.InsecureCookies = append(site.InsecureCookies, r.Path)
		}
		if r.Login && r.Status == 200 && !logins[r.Path] {
			logins[r.Path] = true
			var missing []string
			for _, f := range evaluateHeaders(h, nil, strings.HasPrefix(r.URL, "https://"), false) {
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

func (r HeadersReport) Text() string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}

	fmt.Fprintf(&b, "HTTP security headers of %s, from %d controlled asset(s) (%d reads).\n",
		subject, r.Footprint, r.Reads)
	b.WriteString(r.summarizedNote())
	if len(r.Services) == 0 && len(r.Sites) == 0 {
		b.WriteString("\nNo web service with stored response headers.\n")
		return b.String()
	}

	platforms := map[string]*platformHeaders{}
	var order []string
	for _, s := range r.Services {
		if s.Platform != "" {
			p := platforms[s.Platform]
			if p == nil {
				p = &platformHeaders{hosts: map[string]bool{}, missing: map[string]bool{}}
				platforms[s.Platform] = p
				order = append(order, s.Platform)
			}
			p.hosts[s.Host] = true
			for _, m := range s.Missing {
				p.missing[m] = true
			}
			continue
		}
		if s.RedirectsTo != "" {
			fmt.Fprintf(&b, "\n%s: redirects to %s", s.Host, s.RedirectsTo)
			if len(s.Missing) > 0 {
				fmt.Fprintf(&b, "; missing %s", strings.Join(s.Missing, ", "))
			}
			b.WriteString("\n")
			continue
		}
		from := ""
		if s.FromCrawl {
			from = " (home page, from the crawl)"
		}
		if len(s.Missing) == 0 {
			fmt.Fprintf(&b, "\n%s%s: all checked hardening headers present\n", s.Host, from)
			continue
		}
		fmt.Fprintf(&b, "\n%s%s: missing %s\n", s.Host, from, strings.Join(s.Missing, ", "))
	}

	sort.Strings(order)
	for _, name := range order {
		p := platforms[name]
		fmt.Fprintf(&b, "\n%d name(s) served by %s", len(p.hosts), name)
		if len(p.missing) > 0 {
			fmt.Fprintf(&b, ": missing %s", strings.Join(sortedKeys(p.missing), ", "))
		}
		b.WriteString("\n")
	}

	r.writeSites(&b)
	b.WriteString(r.partialNote() + "\n")
	return b.String()
}

// writeSites writes what the crawled pages of each host showed.
func (r HeadersReport) writeSites(b *strings.Builder) {
	if len(r.Sites) == 0 {
		return
	}
	b.WriteString("\nCrawled pages:\n")
	for _, s := range r.Sites {
		fmt.Fprintf(b, "%s: %d answer(s)", s.Host, s.Answers)
		if s.Partial {
			fmt.Fprintf(b, " (only the first %d URLs read)", crawledPagesPerHost())
		}
		if len(s.Products) > 0 {
			fmt.Fprintf(b, "; software %s", strings.Join(s.Products, ", "))
		}
		if n := len(s.InsecureCookies); n > 0 {
			shown := s.InsecureCookies[:min(n, 3)]
			fmt.Fprintf(b, "; cookies without Secure or HttpOnly on %s", strings.Join(shown, ", "))
			if n > len(shown) {
				fmt.Fprintf(b, " and %d more", n-len(shown))
			}
		}
		for _, lp := range s.LoginPages {
			fmt.Fprintf(b, "; sign-in page %s lacks %s", lp.Path, strings.Join(lp.Missing, ", "))
		}
		if n := len(s.UnpinnedScripts); n > 0 {
			fmt.Fprintf(b, "; %d page(s) load %d outside script(s) without an integrity hash, such as %s",
				s.UnpinnedPages, n, s.UnpinnedScripts[0])
		}
		if n := len(s.OffSiteForms); n > 0 {
			fmt.Fprintf(b, "; %d form(s) post off-site, such as %s", n, s.OffSiteForms[0])
		}
		if n := len(s.PlaintextForms); n > 0 {
			fmt.Fprintf(b, "; %d form(s) submit over plain HTTP, such as %s", n, s.PlaintextForms[0])
		}
		b.WriteString("\n")
	}
}

// platformHeaders gathers the services of the hosts that are aliases of one
// SaaS platform's name, so the report shows the platform's gaps once.
type platformHeaders struct {
	hosts   map[string]bool
	missing map[string]bool
}

func (r HeadersReport) Facts() []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Kind+" "+f.Host)
	}
	return out
}
