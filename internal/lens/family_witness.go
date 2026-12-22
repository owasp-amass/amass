// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "github.com/owasp-amass/amass/v5/internal/graph"

// familyWitnessChains is how many chains of edges are kept for one
// organization's evidence.
const familyWitnessChains = 3

// leadStep is a stored edge on the way from the domain to a record, for the
// record's evidence: from one asset to another, or to the record itself
// when to is unset.
type leadStep struct {
	from graph.Asset
	to   graph.Asset
	edge graph.Relation
}

// netTie is how one of the domain's names reached a netblock: its address
// record and the block's edge containing that address.
type netTie struct {
	name, addr        graph.Asset
	record, contained graph.Relation
}

// lead is the tie's edges up to the block, for the evidence of the
// organizations holding it.
func (t netTie) lead(block graph.Asset) []leadStep {
	if t.name.ID == "" {
		return nil
	}
	return []leadStep{{from: t.name, to: t.addr, edge: t.record}, {from: block, to: t.addr, edge: t.contained}}
}

// withStep is a copy of lead with one more step, or nil when there is no
// lead to extend.
func withStep(lead []leadStep, step leadStep) []leadStep {
	if len(lead) == 0 {
		return nil
	}
	return append(append([]leadStep(nil), lead...), step)
}

// toRecord sets the last step's edge, from its asset to the record: the
// registration edge, one per record.
func toRecord(lead []leadStep, edge graph.Relation) []leadStep {
	if len(lead) == 0 {
		return nil
	}
	out := append([]leadStep(nil), lead...)
	out[len(out)-1].edge = edge
	return out
}

// witnessChain keeps a chain of edges as the evidence tying an
// organization to the domain, up to familyWitnessChains of them.
func (s *familySearch) witnessChain(orgID string, chain []graph.WitnessEdge) {
	if len(chain) > 0 && len(s.witness[orgID]) < familyWitnessChains {
		s.witness[orgID] = append(s.witness[orgID], chain)
	}
}

// leadEdges are the witness edges of steps that end at rec unless they
// name another end.
func leadEdges(rec graph.Asset, via []leadStep) []graph.WitnessEdge {
	out := make([]graph.WitnessEdge, 0, len(via))
	for _, v := range via {
		to := v.to
		if to.ID == "" {
			to = rec
		}
		out = append(out, WitnessOf(v.edge, v.from, to))
	}
	return out
}

// Witnesses are the stored edges that tie the family's organizations to the
// domain: the domain's registration record and the contact naming each, the
// certificates for its names and their subjects, and the address records
// and netblocks leading to a network's holder. It implements
// Witnessed.
func (r FamilyReport) Witnesses() []graph.WitnessEdge { return r.witness }
