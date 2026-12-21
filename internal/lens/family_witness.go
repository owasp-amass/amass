// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "github.com/owasp-amass/amass/v5/internal/graph"

// familyWitnessChains is how many chains of edges are kept for one
// organization's evidence.
const familyWitnessChains = 3

// leadStep is the stored edge that led to a record from an asset, for the
// record's evidence.
type leadStep struct {
	from graph.Asset
	edge graph.Relation
}

// Witnesses are the stored edges that tie the family's organizations to the
// domain: the domain's registration record and the contact naming each, and
// the certificates for its names and their subjects. It implements
// Witnessed.
func (r FamilyReport) Witnesses() []graph.WitnessEdge { return r.witness }
