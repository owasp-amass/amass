// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// LensRun is how one lens's reading went: how many findings it gave the
// rules, and whether it stopped early or failed.
type LensRun struct {
	Lens      string `json:"lens"`
	Findings  int    `json:"findings"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Report is the attack paths of a subject: the steps its findings support,
// the paths they make (ranked), and the fixes that break the most paths.
type Report struct {
	Root     graph.Asset `json:"root"`
	Steps    []Step      `json:"steps"`
	Paths    []Path      `json:"paths"`
	Fixes    []Fix       `json:"fixes"`
	Findings []Finding   `json:"findings"`
	Lenses   []LensRun   `json:"lenses"`
	// States and Outcomes name what the paths move between.
	States   map[string]string  `json:"states"`
	Outcomes map[string]Outcome `json:"outcomes"`
}

// Plan reads the lenses for root (an organization, or a domain), and
// chains their findings into attack paths. It reads only. A lens that fails
// is reported in Lenses and the rest go on.
func Plan(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Report, error) {
	c, err := Rules()
	if err != nil {
		return Report{}, err
	}
	g = graph.Cached(g)
	findings, runs := gather(ctx, g, schema, root, limits)
	steps, paths, fixes := Chain(c, findings)
	resolveTargets(ctx, g, steps)
	// the lists are never null, for a reader that counts them
	if paths == nil {
		paths = []Path{}
	}
	if fixes == nil {
		fixes = []Fix{}
	}
	if findings == nil {
		findings = []Finding{}
	}
	return Report{Root: root, Steps: steps, Paths: paths, Fixes: fixes, Findings: findings, Lenses: runs,
		States: c.States, Outcomes: c.Outcomes}, nil
}

// gather runs the lenses the rules read and turns their answers into
// findings.
func gather(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) ([]Finding, []LensRun) {
	var all []Finding
	var runs []LensRun
	run := func(name string, truncated bool, err error, found []Finding) {
		r := LensRun{Lens: name, Findings: len(found), Truncated: truncated}
		if err != nil {
			r.Error = err.Error()
		}
		runs = append(runs, r)
		all = append(all, found...)
	}

	if r, err := lens.FindDanglingDNS(ctx, g, schema, root, limits); err != nil {
		run("dangling", false, err, nil)
	} else {
		var found []Finding
		for _, f := range r.Findings {
			found = append(found, Finding{Lens: "dangling", Kind: f.Kind, Detail: f.Detail,
				Targets: []Target{{Type: "FQDN", Name: f.Name, ID: f.NameID}}})
		}
		run("dangling", r.Truncated, nil, found)
	}

	if r, err := lens.FindDomains(ctx, g, schema, root, limits); err != nil {
		run("domains", false, err, nil)
	} else {
		var found []Finding
		kinds := map[string][]string{}
		for _, f := range r.Findings {
			kinds[f.Domain] = append(kinds[f.Domain], f.Kind)
			found = append(found, Finding{Lens: "domains", Kind: f.Kind, Detail: f.Detail,
				Targets: []Target{{Type: "FQDN", Name: f.Domain}}})
		}
		// a domain both unlocked and expiring can be lost
		for d, ks := range kinds {
			if slices.Contains(ks, lens.DomainUnlocked) && slices.Contains(ks, lens.DomainExpiring) {
				found = append(found, Finding{Lens: "domains", Kind: kindUnlockedExpiring,
					Detail: d + " has no transfer lock and expires soon", Targets: []Target{{Type: "FQDN", Name: d}}})
			}
		}
		run("domains", r.Truncated, nil, found)
	}

	if r, err := lens.FindEmailSecurity(ctx, g, schema, root, limits); err != nil {
		run("email", false, err, nil)
	} else {
		var found []Finding
		for _, f := range r.Findings {
			found = append(found, Finding{Lens: "email", Kind: f.Kind, Detail: f.Detail,
				Targets: []Target{{Type: "FQDN", Name: f.Domain}}})
		}
		run("email", r.Truncated, nil, found)
	}

	if r, err := lens.FindLookalikes(ctx, g, schema, root, limits); err != nil {
		run("lookalikes", false, err, nil)
	} else {
		var found []Finding
		for _, l := range r.Lookalikes {
			if l.Owner != lens.LookalikeOther {
				continue
			}
			kind, detail := lens.LookalikeOther, l.Domain+" imitates "+l.Imitates
			switch {
			case l.LikelyClone:
				kind, detail = kindClone, detail+" and copies its pages"
			case l.Mail:
				kind, detail = kindLookalikeMail, detail+" and receives mail"
			}
			found = append(found, Finding{Lens: "lookalikes", Kind: kind, Detail: detail,
				Targets: []Target{{Type: "FQDN", Name: l.Domain}}})
		}
		run("lookalikes", r.Truncated, nil, found)
	}

	// endpoints are the internet-facing systems a foothold or a login could
	// be on, for the own-network check
	var endpoints []Target
	if r, err := lens.FindExposure(ctx, g, schema, root, limits); err != nil {
		run("exposure", false, err, nil)
	} else {
		var found []Finding
		for _, c := range r.Classes {
			if c.Count == 0 {
				continue
			}
			f := Finding{Lens: "exposure", Kind: c.Name, Count: c.Count, Detail: c.Title}
			for _, e := range c.Examples {
				f.Targets = append(f.Targets, Target{Name: e})
			}
			if slices.Contains([]string{"remote_access", "network_gateways", "management", "ci_cd", "hosting_panels",
				"login_pages", "webmail", lens.ExposureUnsupported}, c.Name) {
				endpoints = append(endpoints, f.Targets...)
			}
			found = append(found, f)
		}
		run("exposure", r.Truncated, nil, found)
	}

	if r, err := lens.FindVulnerable(ctx, g, schema, root, limits); err != nil {
		run("vulns", false, err, nil)
	} else {
		var found []Finding
		for _, s := range r.Software {
			if len(s.CVEs) == 0 {
				continue
			}
			kind := kindCVE
			var ids []string
			for _, m := range s.CVEs {
				if m.KEV {
					kind = kindKnownExploited
				}
				if len(ids) < 5 {
					ids = append(ids, m.CVE)
				}
			}
			f := Finding{Lens: "vulns", Kind: kind,
				Detail: strings.TrimSpace(s.Product+" "+s.Version) + ": " + strings.Join(ids, ", ")}
			where := strings.Join(s.Endpoints[:min(3, len(s.Endpoints))], ", ")
			if len(s.Endpoints) > 3 {
				where += " and " + strconv.Itoa(len(s.Endpoints)-3) + " more"
			}
			for _, m := range s.CVEs {
				f.Vulns = append(f.Vulns, Vuln{ID: m.CVE, Score: m.Score, Severity: m.Severity, KEV: m.KEV,
					KEVAdded: m.KEVAdded, Software: strings.TrimSpace(s.Product + " " + s.Version), Where: where})
			}
			// the software on each stored service, reached through its host
			// and the service; an endpoint with no stored service (a site's
			// application, a crawled page) is named as it is
			onService := map[string]bool{}
			for _, sv := range s.Services {
				onService[sv.Endpoint] = true
				f.Targets = append(f.Targets, softwareTarget(s, sv))
			}
			for _, e := range s.Endpoints {
				endpoints = append(endpoints, Target{Name: e})
				if !onService[e] {
					f.Targets = append(f.Targets, Target{Name: e})
				}
			}
			found = append(found, f)
		}
		for _, f := range storedFindings(r.Stored) {
			for _, t := range f.Targets {
				if len(t.Via) > 0 {
					endpoints = append(endpoints, Target{Name: t.Via[len(t.Via)-1].Name})
				}
			}
			found = append(found, f)
		}
		run("vulns", r.Truncated, nil, found)
	}

	if r, err := lens.FindHeaders(ctx, g, schema, root, limits); err != nil {
		run("headers", false, err, nil)
	} else {
		var found []Finding
		for _, f := range r.Findings {
			found = append(found, Finding{Lens: "headers", Kind: f.Kind, Detail: f.Detail,
				Targets: []Target{{Name: f.Host}}})
		}
		run("headers", r.Truncated, nil, found)
	}

	if r, err := lens.FindCertificates(ctx, g, schema, root, limits); err != nil {
		run("certs", false, err, nil)
	} else {
		var found []Finding
		for _, f := range r.Findings {
			found = append(found, Finding{Lens: "certs", Kind: f.Kind, Detail: f.Detail,
				Targets: []Target{{Type: "TLSCertificate", Name: f.Subject, ID: f.ID}}})
		}
		run("certs", r.Truncated, nil, found)
	}

	// the people are counted, never named
	if r, err := lens.FindContacts(ctx, g, schema, root, limits); err != nil {
		run("contacts", false, err, nil)
	} else {
		var found []Finding
		if n := len(r.People) + len(r.Emails); n > 0 {
			// a named person is what a lure is written for; mailboxes alone
			// are often role addresses
			kind := kindPeople
			if len(r.People) == 0 {
				kind = kindMailboxes
			}
			found = append(found, Finding{Lens: "contacts", Kind: kind, Count: n,
				Detail: fmt.Sprintf("%d people and %d mailboxes", len(r.People), len(r.Emails))})
		}
		run("contacts", r.Truncated, nil, found)
	}

	if r, err := lens.FindNetworkInfrastructure(ctx, g, schema, root, limits); err != nil {
		run("network", false, err, nil)
	} else {
		var found []Finding
		if inside := ownEndpoints(ctx, g, r.Networks, endpoints); len(inside) > 0 {
			var cidrs []string
			for _, n := range r.Networks {
				cidrs = append(cidrs, n.CIDR)
			}
			found = append(found, Finding{Lens: "network", Kind: kindOwnNetwork, Targets: inside,
				Detail: "in the organization's own address space: " + strings.Join(cidrs[:min(3, len(cidrs))], ", ")})
		}
		run("network", r.Truncated, nil, found)
	}
	gatherDeclared(ctx, g, schema, root, limits, run)
	return all, runs
}

// ownEndpoints are the endpoints whose address is in one of the
// organization's own networks: an address given as such, or a name whose
// stored addresses are.
func ownEndpoints(ctx context.Context, g graph.Graph, networks []lens.OwnNetwork, endpoints []Target) []Target {
	var prefixes []netip.Prefix
	for _, n := range networks {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 {
		return nil
	}
	inside := func(a netip.Addr) bool {
		return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	resolver, _ := g.(graph.AssetResolver)

	var out []Target
	for _, e := range endpoints {
		host := endpointHost(e.Name)
		if host == "" || slices.ContainsFunc(out, func(t Target) bool { return t.Name == e.Name }) {
			continue
		}
		if a, err := netip.ParseAddr(host); err == nil {
			if inside(a) {
				out = append(out, Target{Type: "IPAddress", Name: e.Name})
			}
			continue
		}
		if resolver == nil {
			continue
		}
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: host}, 1)
		if err != nil || len(res.Candidates) == 0 {
			continue
		}
		rels, err := g.Edges(ctx, res.Candidates[0].Asset.ID, "out", "dns_record", time.Time{})
		if err != nil {
			continue
		}
		for _, r := range rels {
			ip, err := g.GetAsset(ctx, r.ToID)
			if err != nil || ip.Type != "IPAddress" {
				continue
			}
			if a, err := netip.ParseAddr(graph.ContentString(ip, "address")); err == nil && inside(a) {
				out = append(out, Target{Type: "FQDN", Name: e.Name, ID: res.Candidates[0].Asset.ID})
				break
			}
		}
	}
	return out
}

// resolveTargets finds the stored asset each step's target names, for a
// reader that draws the steps: a name, an address or a URL.
// storedFindings are the vulnerabilities stored in the database, one finding
// for each asset they are stored on: the service, or the product it runs,
// reached through its host and the service.
func storedFindings(stored []lens.StoredVulnerability) []Finding {
	var order []string
	byAsset := map[string]*Finding{}
	for _, v := range stored {
		f, ok := byAsset[v.AssetID]
		if !ok {
			f = &Finding{Lens: "vulns", Kind: kindCVE, Targets: []Target{storedTarget(v)}}
			byAsset[v.AssetID] = f
			order = append(order, v.AssetID)
		}
		if v.KEV {
			f.Kind = kindKnownExploited
		}
		where := v.Endpoint
		if where == "" {
			where = v.Asset
		}
		f.Vulns = append(f.Vulns, Vuln{ID: v.ID, Score: v.Score, Severity: v.Severity, KEV: v.KEV, Where: where,
			Stored: true, StoredBy: v.Source, Description: v.Description, Reference: v.Reference})
	}
	out := make([]Finding, 0, len(order))
	for _, id := range order {
		f := byAsset[id]
		var ids []string
		for _, v := range f.Vulns[:min(5, len(f.Vulns))] {
			ids = append(ids, v.ID)
		}
		f.Detail = "stored on " + f.Targets[0].Where() + ": " + strings.Join(ids, ", ")
		out = append(out, *f)
	}
	return out
}

// storedTarget is the asset a stored vulnerability is on: a service,
// reached through its host, or the product a service runs, reached through
// the host and the service.
func storedTarget(v lens.StoredVulnerability) Target {
	var via []Target
	if v.Endpoint != "" {
		via = append(via, Target{Name: endpointHost(v.Endpoint)})
	}
	if v.AssetID == v.ServiceID {
		name := v.Endpoint
		if name == "" {
			name = v.Asset
		}
		return Target{Type: "Service", Name: name, ID: v.AssetID, Via: via}
	}
	if v.ServiceID != "" {
		via = append(via, Target{Type: "Service", Name: v.Endpoint, ID: v.ServiceID})
	}
	return Target{Type: v.AssetType, Name: v.Asset + " · stored vulnerabilities", ID: v.AssetID, Via: via}
}

// softwareTarget is vulnerable software on one stored service: the Product
// stored for the service when one names it, else the software as identified,
// reached through the service's host and the service.
func softwareTarget(s lens.VulnerableSoftware, sv lens.VulnerableService) Target {
	kev := 0
	for _, m := range s.CVEs {
		if m.KEV {
			kev++
		}
	}
	name := strings.TrimSpace(s.Product+" "+s.Version) + " · " + plural(len(s.CVEs), "CVE", "CVEs")
	if kev > 0 {
		name += ", " + strconv.Itoa(kev) + " known exploited"
	}
	return Target{Type: "Product", Name: name, ID: sv.ProductID,
		Via: []Target{{Name: endpointHost(sv.Endpoint)}, {Type: "Service", Name: sv.Endpoint, ID: sv.ServiceID}}}
}

func resolveTargets(ctx context.Context, g graph.Graph, steps []Step) {
	names := namer{ctx: ctx, g: g}
	for i := range steps {
		for k := range steps[i].Targets {
			names.resolve(&steps[i].Targets[k])
		}
	}
}

// ResolveFindings finds the stored asset each finding's targets name, for a
// reader that leads from a finding to its evidence. Plan does so for the
// steps alone, which name fewer.
func (r Report) ResolveFindings(ctx context.Context, g graph.Graph) {
	names := namer{ctx: ctx, g: graph.Cached(g), found: map[string]graph.Asset{}}
	for i := range r.Findings {
		for k := range r.Findings[i].Targets {
			names.resolve(&r.Findings[i].Targets[k])
		}
	}
}

// namer resolves targets; found keeps each name looked up, when it is set.
type namer struct {
	ctx   context.Context
	g     graph.Graph
	found map[string]graph.Asset
}

func (n namer) resolve(t *Target) {
	for k := range t.Via {
		n.resolve(&t.Via[k])
	}
	// a product is named for the reader, not by a stored field
	if t.ID != "" || t.Type == "Product" {
		return
	}
	a, known := n.found[t.Name]
	if !known {
		a, _ = Named(n.ctx, n.g, t.Name)
		if n.found != nil {
			n.found[t.Name] = a
		}
	}
	if a.ID != "" {
		t.ID, t.Type = a.ID, a.Type
	}
}

// numberedAS is an autonomous system as the reports write it.
var numberedAS = regexp.MustCompile(`^AS(\d+)$`)

// Named finds the stored asset a report names: a URL, a network, an
// autonomous system (AS64500), an address or a host name, also with a port.
func Named(ctx context.Context, g graph.Graph, name string) (graph.Asset, bool) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return graph.Asset{}, false
	}
	find := func(typ, field, value string) (graph.Asset, bool) {
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: typ, Field: field, Value: value}, 1)
		if err != nil || len(res.Candidates) == 0 {
			return graph.Asset{}, false
		}
		return res.Candidates[0].Asset, true
	}

	name = strings.TrimSpace(name)
	if strings.Contains(name, "://") {
		if a, ok := find("URL", "url", name); ok {
			return a, true
		}
	} else if p, err := netip.ParsePrefix(name); err == nil {
		return find("Netblock", "cidr", p.String())
	} else if m := numberedAS.FindStringSubmatch(name); m != nil {
		return find("AutonomousSystem", "number", m[1])
	}
	host := endpointHost(name)
	if host == "" {
		return graph.Asset{}, false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return find("IPAddress", "address", host)
	}
	return find("FQDN", "name", host)
}

// endpointHost is the host of an endpoint as the lenses write it: a name,
// an address, host:port, or a URL.
func endpointHost(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?# "); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			return s[1:i]
		}
	}
	if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")]
	}
	return strings.ToLower(s)
}
