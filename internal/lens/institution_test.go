// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// The organizations the family lens calls the domain's institution count as
// the subject's own beside its owners: the main one, the same institution
// under its former name, and departments; an affiliate and an unrelated
// organization do not, and an owner already found is not added twice.
func TestInstitutionMembers(t *testing.T) {
	org := func(id string) graph.Asset { return graph.Asset{ID: id, Type: "Organization", Key: id} }
	main := org("acme-university")
	f := FamilyReport{Domain: "acme.example", Main: &main, Members: []FamilyMember{
		{Organization: org("acme-university"), Relation: FamilySame},
		{Organization: org("acme-college"), Relation: FamilySame},
		{Organization: org("acme-library"), Relation: FamilyDepartment},
		{Organization: org("acme-alumni"), Relation: FamilyAffiliate},
		{Organization: org("vendor"), Relation: FamilyOther},
	}}

	got := institutionMembers(f, []graph.Asset{main})
	ids := map[string]bool{}
	for _, a := range got {
		ids[a.ID] = true
	}
	if len(got) != 2 || !ids["acme-college"] || !ids["acme-library"] {
		t.Errorf("institution members: %+v", got)
	}

	// with no owner found, the main organization is the institution too
	if got := institutionMembers(f, nil); len(got) != 3 || got[0].ID != "acme-university" {
		t.Errorf("without owners: %+v", got)
	}
	if got := institutionMembers(FamilyReport{}, nil); got != nil {
		t.Errorf("a family with no main organization: %+v", got)
	}
	// only a domain has a family
	if got := institutionOrganizations(context.Background(), nil, org("acme-university"), nil); got != nil {
		t.Errorf("an organization subject: %+v", got)
	}
}
