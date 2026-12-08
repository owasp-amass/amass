// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"encoding/json"
	"strings"
)

// settleMergedExpansions brings scope expansions in line with the journal's
// merges, when the journal is read; nothing is written, so an undone or
// rejected merge leaves them as they were.
//
// An applied merge moves the duplicate organization's expansions to the
// survivor, so an approved domain stays in the survivor's footprint. While a
// merge is pending the two records are still apart, and an asset proposed
// for both is reviewed once, for the survivor. Either way a pending
// expansion that repeats one the survivor has is set aside as superseded,
// and the model's advice on it goes to the survivor's when that has none.
//
// The journal's lines are those ScopeExpansions read, so the journal is
// read once.
func settleMergedExpansions(hist []json.RawMessage, all []ScopeExpansion) error {
	// applied merges: the duplicate's expansions are the survivor's now
	r := readRedirects(hist)
	movedBy := map[int]string{}
	for i, e := range all {
		if to, last := resolve(r.entities, e.OrgID); to != e.OrgID {
			all[i].OrgID, movedBy[i] = to, last.by
		}
	}

	key := func(org string, e ScopeExpansion) string {
		return org + "\x00" + e.Kind() + "\x00" + strings.ToLower(e.Asset)
	}
	// the expansion that holds each organization's asset: one the
	// organization had itself before one a merge moved to it
	holder := map[string]int{}
	for i, e := range all {
		if e.Status == ProposalSuperseded {
			continue
		}
		k := key(e.OrgID, e)
		h, ok := holder[k]
		if !ok || (movedBy[h] != "" && movedBy[i] == "") {
			holder[k] = i
		}
	}
	setAside := func(i, h int, merge string) {
		all[i].Status, all[i].Reviewer = ProposalSuperseded, SupersededBy(merge)
		if all[h].Advice == nil && all[h].Status == ProposalPending {
			all[h].Advice = all[i].Advice
		}
	}
	for i, e := range all {
		if h := holder[key(e.OrgID, e)]; h != i && movedBy[i] != "" && e.Status == ProposalPending {
			setAside(i, h, movedBy[i])
		}
	}
	// a moved expansion is shown under the survivor's name, when another of
	// the survivor's expansions gives it
	names := map[string]string{}
	for i, e := range all {
		if movedBy[i] == "" && e.Org != "" {
			names[e.OrgID] = e.Org
		}
	}
	for i := range all {
		if n := names[all[i].OrgID]; movedBy[i] != "" && n != "" {
			all[i].Org = n
		}
	}

	// pending merges: duplicate org ID -> survivor org ID -> merge proposal ID
	state, err := duplicateStateOf(hist)
	if err != nil {
		return err
	}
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
	for i, e := range all {
		if e.Status != ProposalPending {
			continue
		}
		for survivor, merge := range merges[e.OrgID] {
			if h, ok := holder[key(survivor, e)]; ok && all[h].Status != ProposalSuperseded {
				setAside(i, h, merge)
				break
			}
		}
	}
	return nil
}
