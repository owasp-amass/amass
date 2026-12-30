// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// fallbackName names a party with no documented Organization by the
// visited asset closest to one (a registration record before the address
// it registers). FQDNs are named by their registrable domain, and a domain
// of the footprint counts as controlled.
func (d dependencyScan) fallbackName(visited []graph.Asset) (string, string, bool, string, error) {
	// An organization reached here was skipped as a placeholder (legal
	// department, someorganization); it never names the party.
	visited = slices.DeleteFunc(slices.Clone(visited), func(a graph.Asset) bool {
		return a.Type == "Organization" && semantics.IsPlaceholderOrganization(graph.AssetLabel(a))
	})
	if len(visited) == 0 {
		return "", "", false, "", nil
	}

	// At an equal distance an asset the search reached names the party
	// better than the asset it started from (an AS's registration record
	// rather than the AS number), then the shorter label wins.
	start := visited[0]
	best := start
	for _, v := range visited[1:] {
		dv, okv := d.w.ownerDist[v.Type]
		db, okb := d.w.ownerDist[best.Type]
		if okv && (!okb || dv < db || (dv == db && (best.ID == start.ID ||
			len(graph.AssetLabel(v)) < len(graph.AssetLabel(best))))) {
			best = v
		}
	}
	switch best.Type {
	case "ContactRecord":
		// A contact with no organization is named by its email domain: one of
		// the subject's own domains makes it the subject's own contact (a
		// university's network engineer), any other names the outside party.
		// a domain the vendor name catalog groups names its party, as the
		// catalog says, before its registration's contact does
		if name := groupedVendor(visited); name != "" {
			return name, "", false, best.ID, nil
		}
		// a relay mailbox (the registrar's, the registry's or a privacy
		// service's) stands in for the registrant, so it names no one: the
		// contact is taken as unidentified
		domains, err := d.w.partyEmailDomains(best, registrationOf(visited, best))
		if err != nil {
			return "", "", false, "", err
		}
		for _, dom := range domains {
			if d.ownDomains[dom] {
				return "", "", true, best.ID, nil
			}
		}
		// An outside domain is named by itself below, not by the mailbox of
		// its registration's contact, which is as often its registrar's or a
		// brand protection firm's as its holder's.
		if len(domains) > 0 && start.Type != "FQDN" && start.Type != "URL" {
			return vendorNameOf(domains[0]), "", false, best.ID, nil
		}
		// Nothing identifies the contact (a redacted WHOIS contact), so its
		// record's internal key would name the party: name it by the next
		// asset reached instead, such as the domain the contact is for. A
		// person never names a party.
		var rest []graph.Asset
		for _, v := range visited {
			if v.ID != best.ID && v.Type != "Person" {
				rest = append(rest, v)
			}
		}
		if len(rest) > 0 {
			return d.fallbackName(rest)
		}
		// Only the contact record's internal key would name it.
		return "", "", false, best.ID, nil
	case "DomainRecord":
		if name := graph.ContentString(best, "domain"); name != "" {
			domain := graph.RegisteredDomain(name)
			return vendorNameOf(domain), "", d.ownDomains[domain], best.ID, nil
		}
	case "FQDN":
		domain := graph.RegisteredDomain(graph.FQDNName(best))
		if reverseZone(domain) || reservedName(graph.FQDNName(best)) {
			// An address's pointer name says nothing about who operates it,
			// and a reserved name reaches no one.
			return "", "", false, best.ID, nil
		}

		return vendorNameOf(domain), "", d.ownDomains[domain], best.ID, nil
	case "URL":
		// A URL is named by its host's registrable domain, like an FQDN: a
		// link back to one of the subject's own sites is its own.
		if u, err := url.Parse(graph.AssetLabel(best)); err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			if _, err := netip.ParseAddr(host); err != nil {
				if reservedName(host) {
					return "", "", false, best.ID, nil
				}
				domain := graph.RegisteredDomain(host)
				return vendorNameOf(domain), "", d.ownDomains[domain], best.ID, nil
			}
		}
	case "Netblock":
		// A network with no stored holder is the subject's own when its
		// own networks hold it, and otherwise unknown: never named by its
		// range, which names no one.
		if p, err := netip.ParsePrefix(graph.ContentString(best, "cidr")); err == nil {
			for _, own := range d.ownNets {
				if own.Bits() <= p.Bits() && own.Contains(p.Masked().Addr()) {
					return "", "", true, best.ID, nil
				}
			}
		}
		return UnattributedAddresses, "", false, best.ID, nil
	case "AutnumRecord":
		// A registration record with no organization is named by the
		// autonomous system it registers, as people write it, with the
		// name it is registered under (AS64500 (EXAMPLE-NET)).
		if n := graph.ContentString(best, "number"); n != "" {
			name := "AS" + n
			if rn := graph.ContentString(best, "name"); rn != "" && !strings.EqualFold(rn, name) {
				name += " (" + rn + ")"
			}
			return name, best.ID, false, best.ID, nil
		}
	case "AutonomousSystem":
		// An autonomous system with no stored registration or organization is
		// named by its number in the form people write it.
		if n := graph.AssetLabel(best); n != "" && !strings.HasPrefix(strings.ToUpper(n), "AS") {
			return "AS" + n, best.ID, false, best.ID, nil
		}
	case "IPAddress":
		addr, err := netip.ParseAddr(graph.AssetLabel(best))
		if err != nil {
			break
		}
		addr = addr.Unmap()
		if reservedAddress(addr) {
			// Private and reserved addresses name no outside party.
			return "", "", false, best.ID, nil
		}
		for _, p := range d.ownNets {
			if p.Contains(addr) {
				return "", "", true, best.ID, nil
			}
		}

		// No network or organization is stored for the address, so who
		// operates it is unknown; the addresses are reported together.
		return UnattributedAddresses, "", false, best.ID, nil
	}

	return graph.AssetLabel(best), best.ID, false, best.ID, nil
}

// contactEmailDomains returns the registered domains of a contact record's
// email identifiers (the Identifier assets reached by a forward "id" edge whose
// id_type is email), lower-cased, de-duplicated and sorted. It is the shared
// helper used by the dependency scan and the ownership-gap search.
func (w *lensWalker) contactEmailDomains(cr graph.Asset) ([]string, error) {
	steps, err := w.steps(cr)
	if err != nil {
		return nil, err
	}

	set := map[string]bool{}
	for _, s := range steps {
		if !s.forward || s.edge.Label != "id" || s.other.Type != "Identifier" ||
			!strings.EqualFold(graph.ContentString(s.other, "id_type"), "email") {
			continue
		}
		if _, dom, ok := strings.Cut(strings.ToLower(graph.ContentString(s.other, "id")), "@"); ok && dom != "" {
			if reg := graph.RegisteredDomain(dom); reg != "" {
				set[reg] = true
			}
		}
	}

	out := make([]string, 0, len(set))
	for dom := range set {
		out = append(out, dom)
	}
	sort.Strings(out)
	return out, nil
}
