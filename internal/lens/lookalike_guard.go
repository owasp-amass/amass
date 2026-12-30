// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"sort"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lookalike"
)

// impersonationGuard adds the negative signal to each candidate whose name
// imitates one of the organization's registered domains (ownDomains): one
// typing mistake from it, the same name with a look-alike spelling swapped
// (rn for m), or the name with a lure word added (acme-login), as
// lookalike.Rules.Imitations has them; and that only its own records, or a
// public source, tie to the organization: every signal it has is asserted
// by the candidate or by a public source. Whoever registered such a domain
// chose the name, can copy the organization's pages and point records at
// it, and can write to a public source as well, so it is more likely an
// impersonation than a sibling. A signal from the organization, an
// authority or both sides clears the candidate, and the same label under
// another suffix is not a typo. It runs after every other signal has named
// its candidates.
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
	// an imitation -> the organization's domain it imitates, the first in
	// order, and how
	type imitating struct {
		of string
		lookalike.Imitation
	}
	imitations := map[string]imitating{}
	sorted := append([]string(nil), ownDomains...)
	sort.Strings(sorted)
	for _, d := range sorted {
		for name, im := range rules.Imitations(d) {
			if _, ok := imitations[name]; !ok {
				imitations[name] = imitating{of: d, Imitation: im}
			}
		}
	}

	apexes := make([]string, 0, len(candidates))
	for apex := range candidates {
		apexes = append(apexes, apex)
	}
	sort.Strings(apexes)
	for _, apex := range apexes {
		im, ok := imitations[apex]
		if !ok || own[apex] || !assertedOnlyBy(candidates[apex].SignalIDs, AssertedByCandidate,
			AssertedByPublic) {
			continue
		}
		var how string
		switch im.Kind {
		case lookalike.ImitationHomoglyph:
			how = fmt.Sprintf("the organization's domain %s with a look-alike spelling (%s)", im.of, im.Detail)
		case lookalike.ImitationCombo:
			how = fmt.Sprintf("the organization's domain %s with the lure word %q added", im.of, im.Detail)
		default:
			how = "one typing mistake from the organization's domain " + im.of
		}
		add(apex, SigLookalikeName, "possible impersonation: "+how+
			", and only its own records tie it to the organization")
	}
}
