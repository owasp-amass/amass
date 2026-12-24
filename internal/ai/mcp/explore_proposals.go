// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/explore"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// maxExploreProposals bounds the proposals the explorer overlays.
const maxExploreProposals = 300

// proposalsView is the proposals awaiting a decision, as the explorer
// overlays them: each with the stored assets it is about.
type proposalsView struct {
	Proposals []exploreProposal `json:"proposals"`
	// Kinds counts the proposals by kind.
	Kinds     map[string]int `json:"kinds"`
	Total     int            `json:"total"`
	Truncated bool           `json:"truncated,omitempty"`
}

// exploreProposal is one proposal of the overlay.
type exploreProposal struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Heading  string         `json:"heading"`
	Reason   string         `json:"reason,omitempty"`
	Question string         `json:"question"`
	Why      []string       `json:"why,omitempty"`
	Assets   []explore.Node `json:"assets"`
	AtRunEnd bool           `json:"at_run_end,omitempty"`
	// Advice is the trained name-kind classifier's answer for a name
	// proposal it is sure of.
	Advice *ai.NameKindPendingAnswer `json:"advice,omitempty"`
}

// proposalsOverlay lists the proposals awaiting a decision whose assets are
// all still stored, the most pressing first, each with why it is placed
// there.
func (v *VizLinks) proposalsOverlay(ctx context.Context) (proposalsView, error) {
	if v.Journal == nil {
		return proposalsView{}, errors.New("no review journal is configured")
	}
	recs, err := lenscli.PendingRecords(v.Journal, entityExists(ctx, v.Runner.Graph))
	if err != nil {
		return proposalsView{}, err
	}

	// a classifier that cannot be read gives no advice; the proposals are
	// still listed
	advice, _ := ai.NameKindPendingAnswers(v.Journal)
	out := proposalsView{Proposals: []exploreProposal{}, Kinds: map[string]int{}, Total: len(recs)}
	for _, r := range recs {
		out.Kinds[r.Kind]++
		if len(out.Proposals) == maxExploreProposals {
			out.Truncated = true
			continue
		}
		p := exploreProposal{ID: r.ID, Kind: r.Kind, Heading: r.Heading, Reason: r.Reason, Question: r.Question,
			Why: r.Why, Assets: []explore.Node{}, AtRunEnd: r.AtRunEnd}
		if a, ok := advice[r.ID]; ok {
			p.Advice = &a
		}
		for _, id := range r.Entities {
			if v.Runner.Graph == nil {
				break
			}
			if a, err := v.Runner.Graph.GetAsset(ctx, id); err == nil {
				p.Assets = append(p.Assets, explore.NodeOf(a))
			}
		}
		out.Proposals = append(out.Proposals, p)
	}
	return out, nil
}

// proposalDetail is one proposal in full, as the user is shown it when asked
// to approve it, with what approving and declining do.
type proposalDetail struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Text    string `json:"text"`
	Approve string `json:"approve,omitempty"`
	Decline string `json:"decline,omitempty"`
}

// proposalOverlayDetail reads one proposal in full.
func (v *VizLinks) proposalOverlayDetail(ctx context.Context, id string) (proposalDetail, error) {
	if v.Journal == nil {
		return proposalDetail{}, errors.New("no review journal is configured")
	}
	if id == "" {
		return proposalDetail{}, errors.New("a proposal ID is required")
	}
	d, err := lenscli.ProposalDetailText(v.Journal, id, assetContext(ctx, v.Runner.Graph))
	if err != nil {
		return proposalDetail{}, err
	}
	out := proposalDetail{ID: id, Kind: d.Kind, Status: d.Status, Text: d.Text}
	if d.Status == review.ProposalPending {
		out.Approve, out.Decline = lenscli.ApprovalEffect(d.Kind, false, "")
	}
	return out, nil
}
