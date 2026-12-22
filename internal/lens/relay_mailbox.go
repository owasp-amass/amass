// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/registrant"
)

// registrationTypes are the records a registry or registrar keeps for a
// registrant, whose contacts it may stand in for.
var registrationTypes = []string{"DomainRecord", "IPNetRecord", "AutnumRecord"}

// partyEmailDomains are the mail domains of a contact's addresses that name
// a party: not those of a relay mailbox, which a registrar, registry or
// privacy service puts in for the registrant (rec is the registration the
// contact is for, when it is known), and not a privacy service's.
func (w *lensWalker) partyEmailDomains(cr, rec graph.Asset) ([]string, error) {
	steps, err := w.steps(cr)
	if err != nil {
		return nil, err
	}
	var relays map[string]bool
	if rec.ID != "" {
		if relays, err = w.relayDomains(rec); err != nil {
			return nil, err
		}
	}

	var out []string
	for _, s := range steps {
		if !s.forward || s.edge.Label != "id" || s.other.Type != "Identifier" ||
			!strings.EqualFold(graph.ContentString(s.other, "id_type"), "email") {
			continue
		}
		local, dom, ok := strings.Cut(strings.ToLower(graph.ContentString(s.other, "id")), "@")
		reg := graph.RegisteredDomain(dom)
		if !ok || reg == "" || relays[reg] || registrant.IsPrivacyProxyName(reg) ||
			relayMailbox(local, graph.ContentString(rec, "domain")) || slices.Contains(out, reg) {
			continue
		}
		out = append(out, reg)
	}

	slices.Sort(out)
	return out, nil
}

// relayMailbox reports whether an address's local part marks it as a
// relay put in for the registrant: one that reads as a redaction
// ("redacted"), or that names the domain it is the contact for
// ("example.com-registrant"), as a registrar's or privacy service's
// per-domain forwarding address does.
func relayMailbox(local, domain string) bool {
	if local == "" {
		return false
	}
	if registrant.IsPrivacyProxyName(local) {
		return true
	}
	domain = strings.ToLower(domain)
	return domain != "" && strings.Contains(local, domain)
}

// relayDomains are the mail domains a registration's registry and
// registrar answer from: its RDAP server's, and its registrar contact's.
// A contact of the registration at one of them is their mailbox, standing
// in for the registrant's.
func (w *lensWalker) relayDomains(rec graph.Asset) (map[string]bool, error) {
	steps, err := w.steps(rec)
	if err != nil {
		return nil, err
	}

	out := map[string]bool{}
	for _, s := range steps {
		if !s.forward {
			continue
		}
		switch {
		case s.edge.Label == "rdap_url" && s.other.Type == "URL":
			if reg := graph.RegisteredDomain(graph.ContentString(s.other, "host")); reg != "" {
				out[reg] = true
			}
		case s.edge.Label == "registrar_contact" && s.other.Type == "ContactRecord":
			domains, err := w.contactEmailDomains(s.other)
			if err != nil {
				return nil, err
			}
			for _, d := range domains {
				out[d] = true
			}
		}
	}
	return out, nil
}

// registrationOf is the registration among visited that a contact reached
// after it is for: the record just before the contact.
func registrationOf(visited []graph.Asset, cr graph.Asset) graph.Asset {
	for i, v := range visited {
		if v.ID == cr.ID && i > 0 && slices.Contains(registrationTypes, visited[i-1].Type) {
			return visited[i-1]
		}
	}
	return graph.Asset{}
}
