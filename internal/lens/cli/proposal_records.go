// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"errors"
	"time"

	"github.com/owasp-amass/amass/v6/internal/review"
)

// PendingRecord is a proposal awaiting a decision, with the stored assets
// it is about, for a reader that draws them (the graph explorer). Kind is
// the proposal's kind as Decide names it; Heading introduces the kind in the
// listings; Reason says, in plain words, why it ranks where it does.
type PendingRecord struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Heading  string   `json:"heading"`
	Reason   string   `json:"reason"`
	Entities []string `json:"entities"`
	// About is the ID of the asset the question is about, or Asset names it
	// when only its type and name are known.
	About   string        `json:"about,omitempty"`
	Asset   ProposedAsset `json:"asset,omitzero"`
	Created time.Time     `json:"created_at,omitzero"`
	// Alike is the same for the proposals a person can decide together
	// (ExplainAlike), empty for one that stands alone, and AskAll is their
	// question for n of them.
	Alike  string             `json:"-"`
	AskAll func(n int) string `json:"-"`
	// AtRunEnd marks a merge the enumeration applies when it ends, which
	// waits for the run and not for a person.
	AtRunEnd bool `json:"at_run_end,omitempty"`
	// Question is what a person is asked, in one line (the heading for a
	// kind that has none).
	Question string `json:"question"`
	// OrgFit marks a question about how two organizations relate.
	OrgFit bool `json:"org_fit,omitempty"`
	// NewUnit is the name of the organization approving would create.
	NewUnit string `json:"new_unit,omitempty"`
	// Unit marks a proposal to put a unit in an organization, which can be
	// approved with another (Choice.Under).
	Unit bool `json:"unit,omitempty"`
}

// ProposedAsset is an asset a proposal knows by its type and name.
type ProposedAsset struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// PendingRecords lists the proposals awaiting a decision whose assets are
// all still stored, the most pressing first, as the pending listing ranks
// them.
func PendingRecords(j *review.Journal, exists EntityExists) ([]PendingRecord, error) {
	if j == nil {
		return nil, errors.New("no review journal is configured")
	}
	ranked, _, err := rankPending(j, exists)
	if err != nil {
		return nil, err
	}

	out := make([]PendingRecord, 0, len(ranked))
	for _, x := range ranked {
		p := PendingRecord{ID: x.rec.id, Kind: x.kind.name, Heading: x.kind.heading, Reason: x.plainReason(),
			Entities: []string{}, About: x.rec.about, Asset: x.rec.asset, Created: x.rec.created, AtRunEnd: x.rec.atRunEnd,
			Alike: x.rec.alike, AskAll: x.rec.askAll, OrgFit: x.rec.orgs != nil, NewUnit: x.rec.newName, Unit: x.rec.unit,
			Question: cmp.Or(x.rec.question, x.kind.heading)}
		for _, e := range x.rec.entities {
			if e != "" {
				p.Entities = append(p.Entities, e)
			}
		}
		if p.About == "" && p.Asset == (ProposedAsset{}) && len(p.Entities) > 0 {
			p.About = p.Entities[0]
		}
		out = append(out, p)
	}
	return out, nil
}
