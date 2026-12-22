// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// footprintOwners are the organizations whose holdings are the subject's
// own: the owners found for it and its institution's other organizations
// (institutionOrganizations). Every lens reads its footprint from them, so
// each counts the same footprint and names the same owners.
func (w *lensWalker) footprintOwners(root graph.Asset) ([]graph.Asset, error) {
	owners, err := w.owningOrganizations(root)
	if err != nil {
		return nil, err
	}
	return append(owners, institutionOrganizations(w.ctx, w.graph, root, owners)...), nil
}

// institutionOrganizations are the organizations the family lens calls a
// domain's own institution, besides the owners already found: the same
// institution under another name (as after a rename) and its departments.
// What they hold is the subject's own too, so an address on the
// institution's network under its former name is not taken for a
// provider's. Nothing is merged in the database. A subject that is not a
// domain, or a family search that fails, adds none.
func institutionOrganizations(ctx context.Context, g graph.Graph, root graph.Asset,
	owners []graph.Asset) []graph.Asset {
	if root.Type != "FQDN" {
		return nil
	}
	f, err := FindOrganizationFamily(ctx, g, root)
	if err != nil {
		return nil
	}
	return institutionMembers(f, owners)
}

// institutionMembers are the family's main organization, its other
// same-institution organizations and its departments, less the owners
// already found, each once.
func institutionMembers(f FamilyReport, owners []graph.Asset) []graph.Asset {
	if f.Main == nil {
		return nil
	}
	have := map[string]bool{}
	for _, o := range owners {
		have[o.ID] = true
	}
	var out []graph.Asset
	add := func(a graph.Asset) {
		if a.ID != "" && a.Type == "Organization" && !have[a.ID] && !standIn(a) {
			have[a.ID] = true
			out = append(out, a)
		}
	}
	add(*f.Main)
	for _, m := range f.Members {
		if m.Relation == FamilySame || m.Relation == FamilyDepartment {
			add(m.Organization)
		}
	}
	return out
}
