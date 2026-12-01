// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// mergeAwards folds the funding records of one award that several sources
// stored (semantics award_keys.json) into the record of the whole award,
// when there is one: the others become its parts, are not counted again,
// and their funders join its own. Records of one award without a whole
// record are separate obligations (budget years) and all stay.
func mergeAwards(rounds []FundingRound) []FundingRound {
	keys := semantics.AwardKeysCatalog()
	keyOf := make([]string, len(rounds))
	wholeOf := map[string]int{} // award number -> the first record of the whole award
	for i, rd := range rounds {
		k, whole := keys.Key(rd.Round)
		keyOf[i] = k
		if _, ok := wholeOf[k]; k != "" && whole && !ok {
			wholeOf[k] = i
		}
	}

	parts := map[int][]int{}
	for i := range rounds {
		if w, ok := wholeOf[keyOf[i]]; ok && keyOf[i] != "" && w != i {
			parts[w] = append(parts[w], i)
		}
	}

	out := make([]FundingRound, 0, len(rounds))
	for i, rd := range rounds {
		if w, ok := wholeOf[keyOf[i]]; ok && keyOf[i] != "" && w != i {
			continue
		}
		for _, p := range parts[i] {
			graph.AddUnique(&rd.Parts, rounds[p].Round)
			for _, inv := range rounds[p].Investors {
				graph.AddUnique(&rd.Investors, inv)
			}
		}
		sort.Strings(rd.Parts)
		sort.Strings(rd.Investors)
		out = append(out, rd)
	}
	return out
}
