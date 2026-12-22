// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// firstSignal returns the first catalog signal a matcher produces.
func firstSignal(matcher string) (OwnershipSignal, bool) {
	defs := signalsByMatcher(matcher)
	if len(defs) == 0 {
		return OwnershipSignal{}, false
	}

	return defs[0], true
}

// reverseDNS reports whether s, seen from a controlled name, is a reverse
// DNS record naming it.
func (g *gapSearch) reverseDNS(s step) bool {
	def, ok := firstSignal(matchReverseDNS)
	return ok && s.other.Type == "IPAddress" && slices.Contains(def.Params.Labels, s.edge.Label)
}

// reverseDNSSignals records an address whose reverse DNS names a
// controlled host, and the names that resolve to that address.
func (g *gapSearch) reverseDNSSignals(cur graph.Asset, s step, hop graph.WitnessEdge) error {
	def, _ := firstSignal(matchReverseDNS)
	addr := s.other
	witness := append(g.pathTo(cur.ID), hop)
	g.add(addr, def.ID, addr.Type+" "+s.edge.Label+" "+cur.Type, witness)

	steps, err := g.w.steps(addr)
	if err != nil {
		return err
	}

	var names []step
	for _, t := range steps {
		if !t.forward && t.other.Type == "FQDN" && t.edge.Label == "dns_record" {
			names = append(names, t)
		}
	}
	names = g.outsideSteps(names)
	if g.hub(def, "dns_record", "in").over(graph.AssetLabel(addr), len(names), false) {
		return nil
	}
	for _, t := range names {
		w := append(append([]graph.WitnessEdge(nil), witness...), WitnessOf(t.edge, addr, t.other))
		g.add(t.other, def.ID, "FQDN dns_record IPAddress "+s.edge.Label+" "+cur.Type, w)
	}

	return nil
}

// ContentValue returns the raw value of one field of an asset's content.
func ContentValue(a graph.Asset, key string) any {
	data, err := json.Marshal(a.Content)
	if err != nil {
		return nil
	}

	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil
	}

	return m[key]
}

// redirectHost returns the host a redirect header value points to: an
// absolute URL in Location or Content-Location, or the url= part of a
// Refresh value. Relative redirects stay on the same host and return "".
func redirectHost(header, value string) string {
	value = strings.TrimSpace(value)
	if header == "refresh" {
		i := strings.Index(strings.ToLower(value), "url=")
		if i < 0 {
			return ""
		}

		value = strings.Trim(strings.TrimSpace(value[i+len("url="):]), `'"`)
	}

	u, err := url.Parse(value)
	if err != nil {
		return ""
	}

	return u.Hostname()
}

// redirectSignals finds services that redirect into apex's namespace; the
// candidates are the names and addresses serving them.
func (g *gapSearch) redirectSignals(apex graph.Asset) error {
	def, ok := firstSignal(matchHTTPRedirect)
	name := strings.ToLower(graph.AssetLabel(apex))
	if !ok || name == "" || !g.read() {
		return nil
	}
	// The store that can read the redirects into the namespace's pages
	// directly is asked for those alone (from services and crawled pages),
	// not for every service and page naming it.
	if r, ok := g.w.graph.(graph.RelationsIntoReader); ok {
		rels, err := r.RelationsInto(g.w.ctx, "redirects_to", "URL", "url", name, true)
		if err == nil {
			return g.redirectsInto(def, apex, name, rels)
		}
		if !errors.Is(err, graph.ErrUnsupported) {
			return err
		}
	}

	services, _, err := g.values.FindByAttribute(g.w.ctx, "Service", "attributes", name, true, 0)
	if err != nil {
		return err
	}
	for _, svc := range services {
		headers := serviceAnswer(svc).Header
		var found string
		for _, h := range def.Params.Headers {
			h = strings.ToLower(h)
			for _, v := range headers[h] {
				if HostWithin(redirectHost(h, v), name) {
					found = h + ": " + v
					break
				}
			}
			if found != "" {
				break
			}
		}
		if found == "" {
			continue
		}

		g.w.assets[svc.ID] = svc
		steps, err := g.w.steps(svc)
		if err != nil {
			return err
		}
		for _, t := range steps {
			if t.forward || t.edge.Label != "port" || (t.other.Type != "FQDN" && t.other.Type != "IPAddress") {
				continue
			}

			witness := append(g.pathTo(apex.ID), matched(svc, apex, "redirects_to", found),
				WitnessOf(t.edge, svc, t.other))
			g.add(t.other, def.ID, "Service "+strings.SplitN(found, ":", 2)[0]+" FQDN", witness)
		}
	}

	return g.pageRedirectSignals(def, apex, name)
}

// pageRedirectSignals finds crawled pages on other hosts that redirect into
// apex's namespace (URL --redirects_to--> URL); the candidates are the
// pages' hosts.
func (g *gapSearch) pageRedirectSignals(def OwnershipSignal, apex graph.Asset, name string) error {
	if !g.read() {
		return nil
	}
	targets, _, err := g.values.FindByAttribute(g.w.ctx, "URL", "url", name, true, 0)
	if err != nil {
		return err
	}
	var rels []graph.Relation
	for _, target := range targets {
		if !HostWithin(graph.ContentString(target, "host"), name) {
			continue
		}
		g.w.assets[target.ID] = target
		steps, err := g.w.steps(target)
		if err != nil {
			return err
		}
		for _, in := range steps {
			if !in.forward && in.edge.Label == "redirects_to" && in.other.Type == "URL" {
				rels = append(rels, in.edge)
			}
		}
	}

	return g.redirectsInto(def, apex, name, rels)
}

// nameserverSignals finds the domain registrations that list every name
// server of a controlled registration, when those servers belong to a
// provider (the organization's own servers are the self-hosted DNS signal).
func (g *gapSearch) nameserverSignals(dr graph.Asset) error {
	def, ok := firstSignal(matchNameserverSet)
	if !ok {
		return nil
	}

	steps, err := g.w.steps(dr)
	if err != nil {
		return err
	}

	var servers []step
	for _, s := range steps {
		if s.forward && s.edge.Label == "name_server" {
			if _, mine := g.owned[s.other.ID]; mine {
				return nil
			}

			servers = append(servers, s)
		}
	}
	if len(servers) < def.Params.MinServers {
		return nil
	}

	// What sharing the set means depends on how its provider assigns name
	// servers: a provider whose customers share servers gives no evidence, and
	// one that gives each account or zone a set drawn from a large pool gives
	// strong evidence when the whole set matches.
	hosts := make([]string, 0, len(servers))
	for _, ns := range servers {
		hosts = append(hosts, graph.AssetLabel(ns.other))
	}
	via := "DomainRecord name_server set"
	if p, ok := nameServerSetProvider(hosts); ok {
		switch p.Assignment {
		case AssignmentShared:
			return nil
		case AssignmentUniqueSet:
			if strong, ok := firstSignal(matchProviderNameserverSet); ok && len(servers) >= strong.Params.MinServers {
				def, via = strong, "DomainRecord name_server set ("+p.Provider+")"
			}
		}
	}

	var shared map[string]graph.Asset
	for _, ns := range servers {
		nsSteps, err := g.w.steps(ns.other)
		if err != nil {
			return err
		}

		listing := map[string]graph.Asset{}
		for _, t := range nsSteps {
			if !t.forward && t.edge.Label == "name_server" && t.other.ID != dr.ID {
				listing[t.other.ID] = t.other
			}
		}
		if shared == nil {
			shared = listing
			continue
		}
		for id := range shared {
			if _, ok := listing[id]; !ok {
				delete(shared, id)
			}
		}
	}
	for id := range shared {
		if _, mine := g.owned[id]; mine {
			delete(shared, id)
		}
	}
	if len(shared) == 0 ||
		g.hub(def, "name_server", "in").over("the name servers of "+graph.AssetLabel(dr), len(shared), false) {
		return nil
	}

	names := make([]string, 0, len(servers))
	for _, ns := range servers {
		names = append(names, graph.AssetLabel(ns.other))
	}

	sort.Strings(names)
	for _, d := range shared {
		witness := append(g.pathTo(dr.ID), matched(dr, d, "same_name_servers", strings.Join(names, ", ")))
		g.add(d, def.ID, via, witness)
	}

	return nil
}

// contextSignals adds the signals judged from a candidate other evidence
// already found: a distinctive word of the owner's name in the candidate's
// name, and against it, a listing as hijacked address space or a parked or
// for-sale page.
func (g *gapSearch) contextSignals(a graph.Asset, c *GapCandidate) error {
	if def, ok := firstSignal(matchReputationListed); ok {
		feeds, err := hijackListings(g.w.ctx, g.w.graph, listedIDs(g.w, a)...)
		if err != nil {
			return err
		}
		for _, f := range feeds {
			g.add(a, def.ID, "listed by "+f, []graph.WitnessEdge{matched(a, a, "reputation_listing", f)})
		}
	}

	if def, ok := firstSignal(matchNameToken); ok {
		label := strings.ToLower(c.Asset)
	names:
		for _, name := range g.knownNames() {
			for _, tok := range nameTokens(name, def.Params) {
				if strings.Contains(label, tok) {
					g.add(a, def.ID, "name "+tok, []graph.WitnessEdge{matched(g.owner, a, "name_contains", tok)})
					break names
				}
			}
		}
	}

	def, ok := firstSignal(matchParkedPage)
	if !ok || a.Type != "FQDN" {
		return nil
	}

	steps, err := g.w.steps(a)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if !s.forward || s.edge.Label != "port" || s.other.Type != "Service" {
			continue
		}

		page := strings.ToLower(graph.ContentString(s.other, "output"))
		for _, phrase := range def.Params.Phrases {
			if phrase = strings.ToLower(phrase); phrase != "" && strings.Contains(page, phrase) {
				g.add(a, def.ID, "Service page", []graph.WitnessEdge{WitnessOf(s.edge, a, s.other),
					matched(s.other, a, "page_says", phrase)})
				return nil
			}
		}
	}

	return nil
}

// knownNames returns the names the subject's organization is known by,
// each once: the name it shows, its legal name, and the names it claims
// (Organization --id--> Identifier of the org_name or legal_name type), such
// as the one a merge kept beside the name it shows.
func (g *gapSearch) knownNames() []string {
	if g.ownerNames != nil {
		return g.ownerNames
	}
	g.ownerNames = orgKnownNames(g.w.ctx, g.w.graph, g.owner)
	return g.ownerNames
}

// orgKnownNames returns the names an organization is known by, each once:
// the name it shows, its legal name, its curated aliases (graph.AliasesOf),
// and the names it claims (Organization
// --id--> Identifier of the org_name or legal_name type), such as a former
// name or the one a merge kept beside the name it shows.
func orgKnownNames(ctx context.Context, g graph.Graph, org graph.Asset) []string {
	names := []string{}
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n != "" && !slices.ContainsFunc(names, func(h string) bool { return strings.EqualFold(h, n) }) {
			names = append(names, n)
		}
	}
	add(graph.AssetLabel(org))
	add(graph.ContentString(org, "legal_name"))
	// documented trade or historic names from a curated alias list
	for _, alias := range graph.AliasesOf(g, org) {
		add(alias)
	}
	if edges, err := g.Edges(ctx, org.ID, "out", "id", time.Time{}); err == nil {
		for _, e := range edges {
			id, err := g.GetAsset(ctx, e.ToID)
			if err != nil || id.Type != "Identifier" {
				continue
			}
			if t := graph.ContentString(id, "id_type"); t == "org_name" || t == "legal_name" {
				add(graph.ContentString(id, "id"))
			}
		}
	}
	return names
}

// nameTokens returns the distinctive words of an organization's name.
func nameTokens(name string, params SignalParams) []string {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})

	var out []string
	for _, w := range words {
		if len(w) >= params.MinLength && !slices.Contains(params.StopWords, w) && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}

	return out
}

// redirectsInto adds the candidates the redirects read into apex's pages
// name: the host of a crawled page of another host (URL --redirects_to-->
// URL), and the names and addresses serving a service (Service
// --redirects_to--> URL).
func (g *gapSearch) redirectsInto(def OwnershipSignal, apex graph.Asset, name string, rels []graph.Relation) error {
	if err := g.w.readAssets(rels); err != nil {
		return err
	}

	for _, rel := range rels {
		target, source := g.w.assets[rel.ToID], g.w.assets[rel.FromID]
		if !HostWithin(graph.ContentString(target, "host"), name) ||
			(source.Type == "URL" && HostWithin(graph.ContentString(source, "host"), name)) {
			continue
		}
		var keep func(step) bool
		switch source.Type {
		case "URL":
			keep = func(s step) bool { return s.forward && s.edge.Label == "domain" && s.other.Type == "FQDN" }
		case "Service":
			keep = func(s step) bool {
				return !s.forward && s.edge.Label == "port" && (s.other.Type == "FQDN" || s.other.Type == "IPAddress")
			}
		default:
			continue
		}

		steps, err := g.w.steps(source)
		if err != nil {
			return err
		}
		for _, s := range steps {
			if !keep(s) {
				continue
			}
			witness := append(g.pathTo(apex.ID), matched(target, apex, "redirects_to", graph.AssetLabel(target)),
				WitnessOf(rel, source, target), WitnessOf(s.edge, source, s.other))
			g.add(s.other, def.ID, source.Type+" redirects_to URL", witness)
		}
	}

	return nil
}
