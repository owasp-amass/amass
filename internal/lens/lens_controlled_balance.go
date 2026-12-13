// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// BalanceMatches keeps at most max of a footprint's assets, taken in
// turn from each type, so that a type with many assets (a site's URLs)
// does not leave out the others (its addresses and services). The assets
// kept are in the order they were found. A footprint cut this way says so.
func BalanceMatches(r ControlledReport, max int) ControlledReport {
	if max <= 0 || len(r.Matches) <= max {
		return r
	}
	byType := map[string][]int{}
	var types []string
	for i, m := range r.Matches {
		t := ""
		if len(m.Nodes) > 0 {
			t = m.Nodes[len(m.Nodes)-1].Type
		}
		if _, ok := byType[t]; !ok {
			types = append(types, t)
		}
		byType[t] = append(byType[t], i)
	}
	sort.Strings(types)
	var keep []int
	for len(keep) < max {
		took := false
		for _, t := range types {
			if len(byType[t]) == 0 || len(keep) == max {
				continue
			}
			keep = append(keep, byType[t][0])
			byType[t] = byType[t][1:]
			took = true
		}
		if !took {
			break
		}
	}
	sort.Ints(keep)
	found := len(r.Matches)
	matches := make([]graph.PlanMatch, 0, len(keep))
	for _, i := range keep {
		matches = append(matches, r.Matches[i])
	}
	r.Matches = matches
	cut := fmt.Sprintf("the drawing holds %d of the %d assets found, picked evenly by type", len(keep), found)
	if r.Truncated && r.Reason != "" {
		r.Reason += "; " + cut
	} else {
		r.Reason = cut
	}
	r.Truncated = true
	return r
}
