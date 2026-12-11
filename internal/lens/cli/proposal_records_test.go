// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// The pending proposals are listed with the assets they are about, and a
// proposal whose assets are gone is left out, as the listing leaves it out.
func TestPendingRecords(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-a", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2",
			Score: 0.6, Decision: "propose"},
		{ID: "dup-b", Survivor: "example college", SurvivorID: "3", Duplicate: "example inc", DuplicateID: "4",
			Score: 0.6, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}

	all, err := PendingRecords(j, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].Kind != "merge" || all[0].Heading == "" || len(all[0].Entities) != 2 {
		t.Fatalf("pending = %+v", all)
	}

	stored := map[string]bool{"1": true, "2": true}
	live, err := PendingRecords(j, func(id string) bool { return stored[id] })
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].ID != "dup-a" {
		t.Errorf("live = %+v", live)
	}
	if _, err := PendingRecords(nil, nil); err == nil {
		t.Error("no journal was not refused")
	}
}
