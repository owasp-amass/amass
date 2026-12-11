// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// PendingRecord is a proposal awaiting a decision, with the stored assets
// it is about, for a reader that draws them (the graph explorer). Kind is
// the proposal's kind as Decide names it; Heading introduces the kind in the
// listings.
type PendingRecord struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Heading  string    `json:"heading"`
	Entities []string  `json:"entities"`
	Created  time.Time `json:"created_at,omitzero"`
	// AtRunEnd marks a merge the enumeration applies when it ends, which
	// waits for the run and not for a person.
	AtRunEnd bool `json:"at_run_end,omitempty"`
}

// PendingRecords lists the proposals awaiting a decision whose assets are
// all still stored, oldest first: those the pending listing shows.
func PendingRecords(j *review.Journal, exists EntityExists) ([]PendingRecord, error) {
	if j == nil {
		return nil, errors.New("no review journal is configured")
	}
	kinds, recs, err := listedKinds(j)
	if err != nil {
		return nil, err
	}

	out := []PendingRecord{}
	for i, k := range kinds {
		for _, r := range recs[i].records() {
			if !r.isPending() || !live(exists, r.entities...) {
				continue
			}
			p := PendingRecord{ID: r.id, Kind: k.name, Heading: k.heading, Entities: []string{}, Created: r.created,
				AtRunEnd: r.atRunEnd}
			for _, e := range r.entities {
				if e != "" {
					p.Entities = append(p.Entities, e)
				}
			}
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Created.Before(out[b].Created) })
	return out, nil
}
