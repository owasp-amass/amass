// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// partnerWordMin is the shortest distinctive word of the organization's
// names that a candidate's label is searched for: a shorter one is
// contained in too many names.
const partnerWordMin = 4

// partnerRedirectGuard adds the negative signal to each candidate that only
// the organization's own site redirecting to it ties to the organization
// (SigRedirectsOut is its only signal) and whose name is not the
// organization's (namedForOrganization): a home page forwarded to such a
// domain more often sends visitors to a partner's or a program's own site
// than to a site the organization moved. It runs after every other signal
// has named its candidates, so a candidate any other evidence ties to the
// organization keeps the redirect as a voice.
func partnerRedirectGuard(candidates map[string]*HorizontalDomain, names, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	apexes := make([]string, 0, len(candidates))
	for apex, d := range candidates {
		if onlySignal(d.SignalIDs, SigRedirectsOut) {
			apexes = append(apexes, apex)
		}
	}
	sort.Strings(apexes)
	for _, apex := range apexes {
		if namedForOrganization(apex, names, ownDomains) {
			continue
		}
		add(apex, SigPartnerRedirect, "the organization's site redirects to it, but its name is not the "+
			"organization's: more likely a partner's or a program's own site")
	}
}

// onlySignal reports whether every signal id is id.
func onlySignal(ids []string, id string) bool {
	for _, s := range ids {
		if s != id {
			return false
		}
	}
	return len(ids) > 0
}

// namedForOrganization reports whether a domain's label is the
// organization's: it spells one of its names or their initials
// (semantics.OrgNameMatchesLabel), holds a distinctive word of one of them,
// or holds the label of one of the organization's own domains, or is held
// in one.
func namedForOrganization(domain string, names, ownDomains []string) bool {
	label := domainLabel(domain)
	if label == "" {
		return false
	}
	for _, n := range names {
		if semantics.OrgNameMatchesLabel(strings.Fields(n), label) {
			return true
		}
		for w := range distinctiveWords(n) {
			if utf8.RuneCountInString(w) >= partnerWordMin && strings.Contains(label, w) {
				return true
			}
		}
	}
	for _, d := range ownDomains {
		own := domainLabel(d)
		if utf8.RuneCountInString(own) >= homepageLabelMin && strings.Contains(label, own) ||
			utf8.RuneCountInString(label) >= homepageLabelMin && strings.Contains(own, label) {
			return true
		}
	}
	return false
}
