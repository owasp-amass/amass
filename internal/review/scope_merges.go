// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"encoding/json"
	"strings"
)

// supersedeMergedExpansions sets aside each pending scope expansion of an
// organization that is the duplicate side of a pending merge, when the
// merge's survivor has an expansion of the same asset: the reviewer then
// decides the asset once, for the survivor. It is worked out when the
// journal is read, so rejecting or undoing the merge makes the expansion
// pending again.
// The journal's lines are those ScopeExpansions read, so the journal is read
// once.
func supersedeMergedExpansions(hist []json.RawMessage, all []ScopeExpansion) error {
	state, err := duplicateStateOf(hist)
	if err != nil {
		return err
	}

	// duplicate org ID -> survivor org ID -> merge proposal ID
	merges := map[string]map[string]string{}
	for _, d := range state {
		p := d.Proposal
		if d.Status != ProposalPending || p.SurvivorID == "" || p.DuplicateID == "" {
			continue
		}
		if merges[p.DuplicateID] == nil {
			merges[p.DuplicateID] = map[string]string{}
		}
		merges[p.DuplicateID][p.SurvivorID] = p.ID
	}
	if len(merges) == 0 {
		return nil
	}

	key := func(org string, e ScopeExpansion) string {
		return org + "\x00" + e.Kind() + "\x00" + strings.ToLower(e.Asset)
	}
	held := map[string]bool{}
	for _, e := range all {
		if e.Status != ProposalSuperseded {
			held[key(e.OrgID, e)] = true
		}
	}

	for i, e := range all {
		if e.Status != ProposalPending {
			continue
		}
		for survivor, merge := range merges[e.OrgID] {
			if held[key(survivor, e)] {
				all[i].Status, all[i].Reviewer = ProposalSuperseded, SupersededBy(merge)
				break
			}
		}
	}
	return nil
}
