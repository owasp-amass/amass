// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"slices"
	"testing"
)

// The domains admitted for an organization are its applied scope
// expansions of a domain: not those pending, rejected or retracted, nor
// another organization's, nor a netblock.
func TestAdmittedDomains(t *testing.T) {
	if (*Journal)(nil).AdmittedDomains() != nil {
		t.Error("a nil journal admits domains")
	}

	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	for _, e := range []ScopeExpansion{
		{OrgID: "org-1", Asset: "acme.com", Status: ProposalApplied, Reviewer: "jeff"},
		{OrgID: "org-1", Asset: "acme.net", Status: ProposalApplied, Reviewer: "jeff"},
		{OrgID: "org-1", Asset: "acme.net", Status: ProposalRetracted, Reviewer: "jeff"},
		{OrgID: "org-1", Asset: "acme.org", Status: ProposalPending},
		{OrgID: "org-1", Asset: "acme.io", Status: ProposalRejected, Reviewer: "jeff"},
		{OrgID: "org-1", AssetType: "Netblock", Asset: "192.0.2.0/24", Status: ProposalApplied, Reviewer: "jeff"},
		{OrgID: "org-2", Asset: "acme.dev", Status: ProposalApplied, Reviewer: "jeff"},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	if got := j.AdmittedDomains()([]string{"org-1"}); !slices.Equal(got, []string{"acme.com"}) {
		t.Errorf("admitted for org-1 = %v, want [acme.com]", got)
	}
	if got := j.AdmittedDomains()([]string{"org-1", "org-2"}); !slices.Equal(got, []string{"acme.com", "acme.dev"}) {
		t.Errorf("admitted for both = %v", got)
	}
}
