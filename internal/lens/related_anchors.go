// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/internal/voices"
)

// ownAnchors are what a related-domain search takes as the organization's
// own: the registered domains, the FQDN assets of their names, and their
// registration records. The signals about the organization's own name
// servers, mail hosts, mailboxes and pages are measured against them.
type ownAnchors struct {
	records []string // DomainRecord IDs
	domains []string // registered domain names
	apexes  []string // FQDN IDs
}

// registrantAnchors are the anchors a search has when nobody named the
// organization's domains: the domains of records, the registration records
// that name the organization, and the names registered by them.
func registrantAnchors(ctx context.Context, g graph.Graph, records []string) ownAnchors {
	own := ownAnchors{records: records}
	seen := map[string]bool{}
	for _, id := range records {
		if dr, err := g.GetAsset(ctx, id); err == nil {
			if d := strings.ToLower(strings.TrimSpace(graph.ContentString(dr, "domain"))); d != "" {
				own.domains = append(own.domains, d)
			}
		}
		regs, err := g.Edges(ctx, id, "in", "registration", time.Time{})
		if err != nil {
			continue
		}
		for _, re := range regs {
			if !seen[re.FromID] {
				seen[re.FromID] = true
				own.apexes = append(own.apexes, re.FromID)
			}
		}
	}
	return own
}

// namedAnchors are the anchors for the domains a caller named as the
// organization's own, such as a session's scope: each name's registered
// domain, once; its FQDN asset, when the graph can look a name up and
// holds it; and the registration records of that asset. A named domain the
// graph does not hold is still the organization's own by name.
func namedAnchors(ctx context.Context, g graph.Graph, names []string) ownAnchors {
	var own ownAnchors
	resolver, _ := g.(graph.AssetResolver)
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		domain := amassdns.RegistrableDomain(name)
		if domain == "" {
			// a name no registry holds is still what the caller named
			domain = name
		}
		if domain == "" || slices.Contains(own.domains, domain) {
			continue
		}
		own.domains = append(own.domains, domain)
		if resolver == nil {
			continue
		}

		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
		if err != nil {
			continue
		}
		for _, c := range res.Candidates {
			if !strings.EqualFold(graph.FQDNName(c.Asset), domain) || slices.Contains(own.apexes, c.Asset.ID) {
				continue
			}
			own.apexes = append(own.apexes, c.Asset.ID)
			regs, err := g.Edges(ctx, c.Asset.ID, "out", "registration", time.Time{})
			if err != nil {
				continue
			}
			for _, re := range regs {
				if !slices.Contains(own.records, re.ToID) {
					own.records = append(own.records, re.ToID)
				}
			}
		}
	}
	return own
}

// admissionText says what the admission rule makes of a candidate, for a
// terminal, or "" for a domain that carries no verdict.
func admissionText(d HorizontalDomain) string {
	switch d.Admission {
	case voices.Alone:
		return "enough alone: " + d.AdmissionReason
	case voices.Together:
		return "enough together: " + d.AdmissionReason
	case voices.Review:
		return "waits for review: " + d.AdmissionReason
	}
	return ""
}
