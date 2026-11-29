// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// hijackListings are the titles of the reputation feeds, among those the
// reputation_listed signal names, that list one of the assets ids: feeds of
// hijacked or rogue address space, whose listing says whoever registered a
// range is not who uses it.
func hijackListings(ctx context.Context, g graph.Graph, ids ...string) ([]string, error) {
	def, ok := firstSignal(matchReputationListed)
	if !ok || len(ids) == 0 {
		return nil, nil
	}
	titles := semantics.ReputationFeedTitles()
	var out []string
	for _, id := range ids {
		ev, err := g.Evidence(ctx, id, 50)
		if err != nil {
			return nil, err
		}
		for _, name := range propertyValues(ev, semantics.ReputationListingProperty) {
			if slices.Contains(def.Params.Feeds, name) {
				t := titles[name]
				if t == "" {
					t = name
				}
				graph.AddUnique(&out, t)
			}
		}
	}
	return out, nil
}

// listedIDs are the assets whose reputation listing speaks for a: an
// address or netblock itself, or the netblocks a network registration
// record registers.
func listedIDs(w *lensWalker, a graph.Asset) []string {
	switch a.Type {
	case "IPAddress", "Netblock":
		return []string{a.ID}
	case "IPNetRecord":
		steps, err := w.steps(a)
		if err != nil {
			return nil
		}
		var out []string
		for _, s := range steps {
			if !s.forward && s.other.Type == "Netblock" {
				out = append(out, s.other.ID)
			}
		}
		return out
	}
	return nil
}
