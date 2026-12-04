// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lookalike"
)

// impersonationGuard adds the negative signal to each candidate whose name
// is one typing mistake from one of the organization's registered domains
// (ownDomains) and that only its own records tie to the organization: every
// signal it has is asserted by the candidate. Whoever registered such a
// domain chose the name, and can copy the organization's pages and point
// records at it, so it is more likely an impersonation than a sibling. A
// signal from the organization, an authority, a public source or both sides
// clears the candidate, and the same label under another suffix is not a
// typo. It runs after every other signal has named its candidates.
func impersonationGuard(candidates map[string]*HorizontalDomain, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	if len(candidates) == 0 || len(ownDomains) == 0 {
		return
	}
	rules, err := lookalike.LoadRules()
	if err != nil {
		return
	}

	own := map[string]bool{}
	for _, d := range ownDomains {
		own[d] = true
	}
	// a typo -> the organization's domain it imitates, the first in order
	typos := map[string]string{}
	sorted := append([]string(nil), ownDomains...)
	sort.Strings(sorted)
	for _, d := range sorted {
		for _, t := range rules.Typos(d) {
			if _, ok := typos[t]; !ok {
				typos[t] = d
			}
		}
	}

	apexes := make([]string, 0, len(candidates))
	for apex := range candidates {
		apexes = append(apexes, apex)
	}
	sort.Strings(apexes)
	for _, apex := range apexes {
		imitates, typo := typos[apex]
		if !typo || own[apex] || !assertedOnlyBy(candidates[apex].SignalIDs, AssertedByCandidate) {
			continue
		}
		add(apex, SigLookalikeName, fmt.Sprintf("possible impersonation: one typing mistake from the "+
			"organization's domain %s, and only its own records tie it to the organization", imitates))
	}
}
