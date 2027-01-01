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

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// LensWeb asks for the web presence of a domain or organization: the URLs it
// controls, the host and address each reaches, and the web applications
// recognized on them. The answer is built in Go from stored URLs; nothing is
// written and no page is fetched.
const LensWeb = "web"

// webExamples bounds the example endpoints kept per summary.
const webExamples = 50

// webLargest bounds the websites a report in words lists by size.
const webLargest = 10

var webLens = SubjectLens{
	Name:        LensWeb,
	Command:     "web",
	Description: "Web presence: URLs and where each points, web applications, outside script sources and status page components",
	Examples: []string{"What web endpoints does <domain> expose?",
		"Which web applications run on <organization>'s sites?",
		"What are <domain>'s websites and where do they point?",
		"Which third parties serve scripts on <organization>'s sites?",
		"What does <organization>'s status page report on?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindWeb(ctx, g, schema, root, opts.Limits)
	},
}

// WebEndpoint is one URL the subject controls, with where it points.
type WebEndpoint struct {
	URL    string `json:"url"`
	Host   string `json:"host,omitempty"`
	Scheme string `json:"scheme,omitempty"`
	// Addresses are the IPs the URL is stored as reaching; Service is the
	// "host:port" of a service stored on it, when either is recorded.
	Addresses []string `json:"addresses,omitempty"`
	Service   string   `json:"service,omitempty"`
	// ArchivedSince is when a web archive (Wayback, Common Crawl) first
	// captured the URL, for a URL the archive collectors stored.
	ArchivedSince string `json:"archived_since,omitempty"`
	// Historical marks an archived URL whose host has no stored address: a
	// likely decommissioned endpoint that old links and bookmarks may still
	// reach.
	Historical bool `json:"historical,omitempty"`
	// host is the URL's stored host name, when it is linked to one.
	host graph.Asset
}

// WebReport is the result of the web lens.
type WebReport struct {
	lensBase
	// Endpoints are URLs on the subject's own registered domains; External
	// are URLs on other domains (social profiles, third-party policy or
	// hosting pages) that the subject still controls.
	Endpoints []WebEndpoint `json:"endpoints"`
	External  []WebEndpoint `json:"external,omitempty"`
	// OnDomains and OffDomain count them all: the lists hold the first few.
	OnDomains int `json:"on_domains,omitempty"`
	OffDomain int `json:"off_domain,omitempty"`
	// Sites are the subject's websites with a stored address, by how many
	// pages of each are stored, the most first.
	Sites []WebSite `json:"sites,omitempty"`
	// Applications are the web applications recognized on the subject's sites
	// from the stored URLs.
	Applications []WebApplication `json:"applications,omitempty"`
	Total        int              `json:"total"`
	// Archived counts the URLs a web archive captured; Historical lists the
	// archived URLs on the subject's own domains whose host has no stored
	// address.
	Archived   int           `json:"archived,omitempty"`
	Historical []WebEndpoint `json:"historical,omitempty"`
	// Scripts are the outside registered domains the subject's crawled
	// pages load scripts from, most pages first.
	Scripts []WebScriptSource `json:"scripts,omitempty"`
	// SameSites are the sites other names of the subject serve too
	// (catch-all virtual hosts), most names first.
	SameSites []WebSameSite `json:"same_sites,omitempty"`
	// StatusPages are the subject's hosts that serve its status page, with
	// the components each reports.
	StatusPages []WebStatusPage `json:"status_pages,omitempty"`

	// every endpoint, for a page that shows them all
	all map[string][]WebEndpoint
}

// WebSite is a website of the subject. Its pages are the stored addresses
// that differ in more than their scheme, query or fragment, without the
// static files (images, scripts, styles).
type WebSite struct {
	Host  string `json:"host"`
	ID    string `json:"id,omitempty"`
	Pages int    `json:"pages"`
}

// webSites counts the pages of each site.
func webSites(endpoints []WebEndpoint) []WebSite {
	files := semantics.WebFilesCatalog().Sitemaps
	seen := map[string]bool{}
	at := map[string]int{}
	var out []WebSite
	for _, e := range endpoints {
		u, err := url.Parse(e.URL)
		if err != nil || e.Historical || e.Host == "" || files.SkipsPage(u.Path) {
			continue
		}
		host := strings.ToLower(e.Host)
		key := host + "/" + strings.Trim(u.Path, "/")
		if seen[key] {
			continue
		}
		seen[key] = true
		i, ok := at[host]
		if !ok {
			i = len(out)
			at[host] = i
			out = append(out, WebSite{Host: host})
		}
		out[i].Pages++
		out[i].ID = cmp.Or(out[i].ID, e.host.ID)
	}
	slices.SortFunc(out, func(a, b WebSite) int {
		return cmp.Or(cmp.Compare(b.Pages, a.Pages), strings.Compare(a.Host, b.Host))
	})
	return out
}

// viewRows gives the page every endpoint, not the first few.
func (r WebReport) viewRows() map[string]any {
	out := map[string]any{}
	for name, list := range r.all {
		var rows []any
		if raw, err := json.Marshal(list); err == nil && json.Unmarshal(raw, &rows) == nil && len(rows) > 0 {
			out[name] = rows
		}
	}
	return out
}

// FindWeb lists the URLs a domain or organization controls, where each
// points, and the web applications recognized on them. It reads only.
func FindWeb(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (WebReport, error) {
	g = graph.Cached(g)
	var out WebReport
	s, err := newScope(ctx, g, schema, root, limits, LensWeb)
	if err != nil {
		return out, err
	}

	ordered, err := s.ownedURLs()
	if err != nil {
		return out, err
	}
	for _, u := range ordered {
		ep, err := s.webEndpoint(u)
		if err != nil {
			return out, err
		}
		out.Total++
		own := ep.Host != "" && s.ownDomains[graph.RegisteredDomain(ep.Host)]
		if err := s.archivedState(u, own, &ep); err != nil {
			return out, err
		}
		if ep.ArchivedSince != "" {
			out.Archived++
		}
		if ep.Historical {
			out.Historical = append(out.Historical, ep)
		}
		// A URL on one of the subject's own registered domains is its own web
		// surface; one on another domain is an off-domain presence.
		if own {
			out.Endpoints = append(out.Endpoints, ep)
		} else {
			out.External = append(out.External, ep)
		}
	}

	out.Applications = identifyWebApplications(ordered)
	out.Scripts = thirdPartyScripts(ctx, g, s)
	out.SameSites = sameSites(ctx, g, s)
	out.StatusPages = statusPages(ctx, g, s)
	sortEndpoints(out.Endpoints)
	sortEndpoints(out.External)
	sortEndpoints(out.Historical)
	sort.Slice(out.Applications, func(i, j int) bool {
		if out.Applications[i].Site != out.Applications[j].Site {
			return out.Applications[i].Site < out.Applications[j].Site
		}
		return out.Applications[i].Product < out.Applications[j].Product
	})
	out.OnDomains, out.OffDomain = len(out.Endpoints), len(out.External)
	out.Sites = webSites(out.Endpoints)
	out.all = map[string][]WebEndpoint{"endpoints": out.Endpoints, "external": out.External, "historical": out.Historical}
	out.Endpoints = out.Endpoints[:min(webExamples, len(out.Endpoints))]
	out.External = out.External[:min(webExamples, len(out.External))]
	out.Historical = out.Historical[:min(webExamples, len(out.Historical))]
	out.Sites = out.Sites[:min(webExamples, len(out.Sites))]
	out.lensBase = s.base()
	return out, nil
}

// ownedURLs returns the URL assets the subject controls: those in the
// footprint, and those linked forward from an owned asset by an edge the
// footprint walk does not follow (a service's security.txt pages, for
// example). The order is stable so reports do not shuffle between runs.
func (s *scope) ownedURLs() ([]graph.Asset, error) {
	urls := map[string]graph.Asset{}
	for _, id := range s.order {
		if s.spent() {
			break
		}
		a := s.owned[id]
		if a.Type == "URL" {
			urls[a.ID] = a
			continue
		}
		steps, err := s.w.steps(a)
		if err != nil {
			return nil, err
		}
		for _, st := range steps {
			if st.forward && st.other.Type == "URL" {
				urls[st.other.ID] = st.other
			}
		}
	}

	ordered := make([]graph.Asset, 0, len(urls))
	for _, u := range urls {
		ordered = append(ordered, u)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	ids := make([]string, 0, len(ordered))
	for _, u := range ordered {
		ids = append(ids, u.ID)
	}
	graph.ReadInOrder(s.w.graph, ids)
	return ordered, nil
}

// webEndpoint builds an endpoint from a stored URL: its host and scheme, and
// the addresses and service it is stored as reaching.
func (s *scope) webEndpoint(u graph.Asset) (WebEndpoint, error) {
	ep := WebEndpoint{
		URL:    urlRaw(u),
		Host:   graph.ContentString(u, "host"),
		Scheme: graph.ContentString(u, "scheme"),
	}
	// Fall back to the raw URL when the host or scheme is not stored
	// separately, so classification and display work either way.
	if (ep.Host == "" || ep.Scheme == "") && ep.URL != "" {
		if parsed, err := url.Parse(ep.URL); err == nil {
			if ep.Host == "" {
				ep.Host = parsed.Hostname()
			}
			if ep.Scheme == "" {
				ep.Scheme = parsed.Scheme
			}
		}
	}

	steps, err := s.w.steps(u)
	if err != nil {
		return ep, err
	}
	for _, st := range steps {
		if !st.forward {
			continue
		}
		switch st.other.Type {
		case "IPAddress":
			if ip := graph.ContentString(st.other, "address"); ip != "" {
				graph.AddUnique(&ep.Addresses, ip)
			}
		case "Service":
			if ep.Service == "" {
				ep.Service = graph.AssetLabel(st.other)
			}
		case "FQDN":
			if st.edge.Label == "domain" {
				ep.host = st.other
			}
		}
	}
	sort.Strings(ep.Addresses)
	return ep, nil
}

// archivedState reads whether a web archive captured the URL, and for an
// archived URL on the subject's own domains, whether its host still has a
// stored address. Without one the endpoint is historical: Amass knows only
// stored DNS records, so this says "no stored address", not that the name
// is gone.
func (s *scope) archivedState(u graph.Asset, own bool, ep *WebEndpoint) error {
	if s.spent() {
		return nil
	}

	ev, err := s.w.graph.Evidence(s.w.ctx, u.ID, 50)
	if err != nil {
		return nil
	}
	first := propertyValues(ev, propArchiveFirstSeen)
	if len(first) == 0 {
		return nil
	}

	sort.Strings(first)
	ep.ArchivedSince = first[0]
	if !own || ep.host.ID == "" {
		return nil
	}

	res, err := resolveName(s.w, ep.host)
	if err != nil {
		return err
	}
	ep.Historical = len(res.Addresses) == 0
	return nil
}

// propArchiveFirstSeen is the property the archive collectors write on a URL
// (engine/plugins/archive): the date an archive first captured it.
const propArchiveFirstSeen = "archive_first_seen"

// urlRaw returns a URL asset's stored string, falling back to its key.
func urlRaw(u graph.Asset) string {
	if raw := graph.ContentString(u, "url"); raw != "" {
		return raw
	}
	return graph.AssetLabel(u)
}

func sortEndpoints(eps []WebEndpoint) {
	sort.Slice(eps, func(i, j int) bool { return eps[i].URL < eps[j].URL })
}

// Text implements Report.
func (r WebReport) Text() string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}

	fmt.Fprintf(&b, "Web presence of %s: %d URL(s) — %d on its domains, %d off-domain (%d reads).\n",
		subject, r.Total, r.OnDomains, r.OffDomain, r.Reads)
	b.WriteString(r.summarizedNote())
	if r.Archived > 0 {
		fmt.Fprintf(&b, "%d of them were captured by web archives (Wayback Machine, Common Crawl).\n", r.Archived)
	}

	if r.Total == 0 && len(r.Scripts) == 0 && len(r.SameSites) == 0 && len(r.StatusPages) == 0 {
		b.WriteString("\nNo stored URL is controlled by the subject.\n")
		return b.String()
	}

	if len(r.Sites) > 0 {
		b.WriteString("\nIts largest websites, by pages stored:\n")
		for _, s := range r.Sites[:min(webLargest, len(r.Sites))] {
			fmt.Fprintf(&b, "  %s: %d\n", s.Host, s.Pages)
		}
	}
	if len(r.Endpoints) > 0 {
		b.WriteString("\nEndpoints on its domains:\n")
		for _, e := range r.Endpoints {
			writeEndpoint(&b, e)
		}
	}
	if len(r.External) > 0 {
		b.WriteString("\nOff-domain URLs (social profiles, third-party pages):\n")
		for _, e := range r.External {
			writeEndpoint(&b, e)
		}
	}
	if len(r.Historical) > 0 {
		b.WriteString("\nArchived endpoints whose host has no stored address (likely decommissioned; old links " +
			"may still point at them):\n")
		for _, e := range r.Historical {
			writeEndpoint(&b, e)
		}
	}

	if len(r.Applications) > 0 {
		b.WriteString("\nWeb applications recognized:\n")
		for _, a := range r.Applications {
			// the application's own release, then the libraries it bundles
			// under their own names, so a bundled release is never read as
			// the application's
			fmt.Fprintf(&b, "  %s: %s", a.Site, a.String())
			if a.Vendor != "" {
				fmt.Fprintf(&b, " (%s)", a.Vendor)
			}
			for _, id := range a.Identified {
				if id.Product != a.Product {
					fmt.Fprintf(&b, "; bundles %s %s", id.Product, id.Version)
				}
			}
			b.WriteString("\n")
		}
	}

	for _, ss := range r.SameSites {
		fmt.Fprintf(&b, "\n%d name(s) serve the same site as %s (catch-all virtual hosts, read no further than "+
			"their home page): %s\n", len(ss.Hosts), ss.Site, strings.Join(ss.Hosts, ", "))
	}
	for _, sp := range r.StatusPages {
		fmt.Fprintf(&b, "\nStatus page at %s reports %d component(s): %s\n", sp.Host, len(sp.Components),
			strings.Join(sp.Components, ", "))
	}
	if len(r.Scripts) > 0 {
		b.WriteString("\nScripts its crawled pages load from other organizations' domains (code they serve " +
			"runs in its pages):\n")
		for _, s := range r.Scripts {
			fmt.Fprintf(&b, "  %s: %d page(s) on %s, from %s", s.Domain, s.Pages, strings.Join(s.Sites, ", "),
				strings.Join(s.Hosts, ", "))
			if s.Plaintext {
				b.WriteString("; loaded over plain HTTP")
			}
			if s.Unpinned > 0 {
				fmt.Fprintf(&b, "; %d page(s) load it without an integrity hash", s.Unpinned)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("\nThese are stored URLs, not a live crawl." + r.partialNote() + "\n")
	return b.String()
}

func writeEndpoint(b *strings.Builder, e WebEndpoint) {
	fmt.Fprintf(b, "  %s", e.URL)
	if len(e.Addresses) > 0 {
		fmt.Fprintf(b, " -> %s", strings.Join(e.Addresses, ", "))
	}
	if e.Service != "" {
		fmt.Fprintf(b, " [%s]", e.Service)
	}
	if e.ArchivedSince != "" {
		day, _, _ := strings.Cut(e.ArchivedSince, "T")
		fmt.Fprintf(b, " (archived since %s)", day)
	}
	b.WriteString("\n")
}

// Facts implements Report.
func (r WebReport) Facts() []string {
	out := make([]string, 0, len(r.Endpoints)+len(r.Applications))
	for _, e := range r.Endpoints {
		out = append(out, "web endpoint "+e.URL)
	}
	for _, a := range r.Applications {
		out = append(out, a.Product+" on "+a.Site)
	}
	for _, e := range r.Historical {
		out = append(out, "historical endpoint "+e.URL)
	}
	for _, s := range r.Scripts {
		out = append(out, "scripts from "+s.Domain)
	}
	for _, ss := range r.SameSites {
		out = append(out, "same site as "+ss.Site+": "+strings.Join(ss.Hosts, ", "))
	}
	for _, sp := range r.StatusPages {
		out = append(out, "status page "+sp.Host+": "+strings.Join(sp.Components, ", "))
	}
	return out
}
