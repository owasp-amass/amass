// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// Review decisions.
const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
	DecisionRetract = "retract"
)

// ProposalsText lists the journal's proposals as amass review proposals
// does.
func ProposalsText(j *review.Journal) (string, error) {
	var out bytes.Buffer
	err := listProposals(j, "text", false, &out)
	return out.String(), err
}

// PendingProposalsText lists only the proposals awaiting a decision, so the
// assistant can surface newly-proposed items for immediate review without
// wading through already-decided ones.
func PendingProposalsText(j *review.Journal) (string, error) {
	var out bytes.Buffer
	err := pendingProposalsLive(j, nil, ProposalPage{}, &out)
	return out.String(), err
}

// PendingProposalsTextLive is PendingProposalsText, hiding the proposals
// whose entities are no longer in the database (exists), with a count of how
// many it hid, and showing the page asked for.
func PendingProposalsTextLive(j *review.Journal, exists EntityExists, page ProposalPage) (string, error) {
	var out bytes.Buffer
	err := pendingProposalsLive(j, exists, page, &out)
	return out.String(), err
}

// Choice is a decision on a proposal, with what a person chooses beside it.
type Choice struct {
	// Decision is one of the review decisions, on the proposal ID.
	Decision string
	ID       string
	// As says what an approved name proposal names (person or organization),
	// which those require, or how the two organizations of a merge, unit or
	// subsidiary proposal relate (lens.Fit); every other kind refuses it.
	As string
	// WrittenAs is how a person's name is written, for approving a name
	// proposal as a person whose name the rules cannot split into a given and
	// a family name, such as one written without a space. Only its spaces and
	// punctuation may differ from the name given.
	WrittenAs string
	// Under is the organization a unit is a part of, or the one a question
	// about two organizations should name, when it is not the one proposed: an organization's ID or name, or NewParent and the name of a
	// part to record. Approving an applied unit proposal with it moves the
	// unit there.
	Under string
	// Reviewer is recorded as who decided.
	Reviewer string
	// Only decides just this name proposal, not every pending one of the same
	// name in the same field, or just this merge.
	Only bool
}

// Decide approves, rejects or retracts a proposal of any kind as amass
// review does, and returns what it reports. Approving and retracting write
// to the Asset Database through g; rejecting only appends to the journal.
func Decide(ctx context.Context, g oamrepo.Adapter, j *review.Journal, c Choice) (string, error) {
	decision, id, as, writtenAs, reviewer, only := c.Decision, c.ID, c.As, c.WrittenAs, c.Reviewer, c.Only
	if as != "" && decision != DecisionApprove {
		return "", errors.New("-as is only for approving a proposal")
	}
	if c.Under != "" && decision != DecisionApprove {
		return "", errors.New("-under is only for approving a proposal")
	}
	if writtenAs != "" && as != review.NameKindPerson {
		return "", errors.New("-name is only for approving a name proposal (nk-...) as a person")
	}
	if review.IsContribution(id) && decision != DecisionRetract {
		return "", errors.New("a contribution was applied when it was approved; retract it to undo it")
	}
	if only && (decision == DecisionRetract || (!review.IsNameKindProposal(id) && !isMergeProposal(id)) ||
		(isMergeProposal(id) && decision != DecisionApprove)) {
		return "", errors.New("-only is only for approving or rejecting a name proposal (nk-...) or approving a merge " +
			"(dup-...)")
	}

	var out bytes.Buffer
	var err error
	if decision == DecisionApprove && isRelationProposal(id) {
		if done, err := approveUnit(ctx, g, j, c, &out); done || err != nil {
			return out.String(), err
		}
	}
	if decision == DecisionApprove && !review.IsNameKindProposal(id) {
		// a question about two organizations takes other answers than the
		// one it proposes
		if done, err := decideOrgFit(ctx, g, j, c, &out); done || err != nil {
			return out.String(), err
		}
	}
	switch decision {
	case DecisionReject:
		if review.IsNameKindProposal(id) {
			err = rejectNameKind(j, id, reviewer, only, &out)
			break
		}
		err = rejectProposal(j, id, reviewer, &out)
	case DecisionApprove:
		switch {
		case review.IsScopeExpansion(id):
			// before isRelationProposal, whose pattern its IDs also fit
			err = decideScopeExpansion(j, id, review.ProposalApplied, reviewer, &out)
		case review.IsOrgNamedProposal(id):
			err = approveOrgNamed(ctx, g, j, id, reviewer, &out)
		case review.IsNameKindProposal(id):
			err = approveNameKind(ctx, g, j, id, as, writtenAs, reviewer, only, &out)
		case isPersonNamedProposal(id):
			err = approvePersonNamed(ctx, g, j, id, reviewer, &out)
		case isIdentityProposal(id):
			err = approveIdentity(ctx, g, j, id, reviewer, &out)
		case isMergeProposal(id):
			err = approveMerge(ctx, g, j, id, reviewer, only, &out)
		case isAccountProposal(id):
			err = approveAccount(ctx, g.Repo, j, id, reviewer, &out)
		case isRelationProposal(id):
			err = approveRelation(ctx, g.Repo, j, id, reviewer, &out)
		default:
			err = approveProposal(ctx, g, j, id, reviewer, &out)
		}
	case DecisionRetract:
		switch {
		case review.IsOrgNamedProposal(id):
			err = retractOrgNamed(ctx, g, j, id, reviewer, &out)
		case review.IsNameKindProposal(id):
			err = retractNameKind(ctx, g, j, id, reviewer, &out)
		case isPersonNamedProposal(id):
			err = retractPersonNamed(ctx, g, j, id, reviewer, &out)
		case isIdentityProposal(id):
			err = retractIdentity(ctx, g, j, id, reviewer, &out)
		case isMergeProposal(id):
			err = retractMerge(ctx, g, j, id, reviewer, &out)
		case isAccountProposal(id):
			err = retractAccount(ctx, g.Repo, j, id, reviewer, &out)
		case review.IsScopeExpansion(id):
			// before isRelationProposal, whose pattern its IDs also fit
			err = retractScopeExpansion(j, id, reviewer, &out)
		case isRelationProposal(id):
			err = retractRelation(ctx, g, g.Repo, j, id, reviewer, &out)
		case isDocumentDecision(id):
			err = retractDocument(ctx, g.Repo, j, id, reviewer, &out)
		case review.IsContribution(id):
			err = retractContribution(ctx, g, j, id, reviewer, &out)
		default:
			err = retractProposal(ctx, g, j, id, reviewer, &out)
		}
	default:
		err = fmt.Errorf("decision must be %s, %s or %s", DecisionApprove, DecisionReject, DecisionRetract)
	}

	return out.String(), err
}

// retractContribution undoes an assistant's contribution: its source tags,
// and what only it recorded.
func retractContribution(ctx context.Context, w review.ContributionWriter, j *review.Journal, id, reviewer string,
	out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	if err := review.RetractContribution(ctx, w, j, id, reviewer); err != nil {
		return err
	}

	_, err := fmt.Fprintf(out, "Retracted %s; what only it recorded was removed.\n", id)
	return err
}
