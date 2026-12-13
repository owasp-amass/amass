// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A footprint with more assets than a drawing holds keeps them in turn
// from each type, so many URLs do not leave out the addresses and
// services, and says it was cut.
func TestBalanceMatches(t *testing.T) {
	match := func(typ string, n int) graph.PlanMatch {
		return graph.PlanMatch{Nodes: []graph.Asset{{ID: "root", Type: "FQDN"},
			{ID: fmt.Sprintf("%s-%d", typ, n), Type: typ}}}
	}
	var r ControlledReport
	for n := 0; n < 20; n++ {
		r.Matches = append(r.Matches, match("URL", n))
	}
	for n := 0; n < 3; n++ {
		r.Matches = append(r.Matches, match("IPAddress", n), match("Service", n))
	}

	got := BalanceMatches(r, 10)
	counts := map[string]int{}
	for _, m := range got.Matches {
		counts[m.Nodes[1].Type]++
	}
	if len(got.Matches) != 10 || counts["IPAddress"] != 3 || counts["Service"] != 3 || counts["URL"] != 4 {
		t.Errorf("kept %d: %v", len(got.Matches), counts)
	}
	if !got.Truncated || !strings.Contains(got.Reason, "10 of the 26 assets found, picked evenly by type") {
		t.Errorf("not said to be cut: %v %q", got.Truncated, got.Reason)
	}
	// in the order found
	if got.Matches[0].Nodes[1].ID != "URL-0" || got.Matches[3].Nodes[1].ID != "URL-3" {
		t.Errorf("order: %s %s", got.Matches[0].Nodes[1].ID, got.Matches[3].Nodes[1].ID)
	}
	// a footprint that fits is left as it is
	if small := BalanceMatches(ControlledReport{Matches: r.Matches[:5]}, 10); len(small.Matches) != 5 ||
		small.Truncated {
		t.Errorf("a footprint that fits: %d %v", len(small.Matches), small.Truncated)
	}
}
