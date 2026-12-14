// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// listProposals prints every proposal in the journal, by kind.
func listProposals(j *review.Journal, format string, explicit bool, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}

	kinds, recs, err := listedKinds(j)
	if err != nil {
		return err
	}
	// Text unless JSON is asked for: -format defaults to json for search.
	if explicit && format == "json" {
		all := map[string]any{}
		for i, k := range kinds {
			all[k.key] = recs[i].entries(nil)
		}
		return writeJSON(out, all)
	}

	for i, k := range kinds {
		// the first kind is always shown, saying when it has none
		if i == 0 {
			_, err = fmt.Fprintln(out, recs[i].text(nil))
		} else if len(recs[i].records()) > 0 {
			_, err = fmt.Fprint(out, "\n"+k.heading+":\n\n"+recs[i].text(nil))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// pendingProposals prints only the journal's proposals that are still awaiting
// a decision, so new ones can be surfaced for immediate review. The output has
// the same shape as listProposals, limited to Status == ProposalPending.
func pendingProposals(j *review.Journal, out io.Writer) error {
	return pendingProposalsLive(j, nil, out)
}

// EntityExists reports whether an entity is still in the Asset Database. The
// review listings use it to hide proposals left over from a database that was
// since wiped: their entities no longer exist, so they cannot be decided.
type EntityExists func(id string) bool

// live reports whether every entity is still stored, or true when there is no
// check.
func live(exists EntityExists, ids ...string) bool {
	if exists == nil {
		return true
	}
	for _, id := range ids {
		if id != "" && !exists(id) {
			return false
		}
	}
	return true
}

// pendingProposalsLive is pendingProposals, leaving out the proposals whose
// entities exists says are gone, and saying how many it left out. The
// proposals are numbered, the most pressing first (rankPending), each with
// why it ranks there and how to decide it.
func pendingProposalsLive(j *review.Journal, exists EntityExists, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}

	ranked, stale, err := rankPending(j, exists)
	if err != nil {
		return err
	}
	// atRunEnd are the merges the enumeration applies when it ends: listed,
	// but not counted as awaiting a person
	atRunEnd := 0
	for _, x := range ranked {
		if x.rank == rankAtRunEnd {
			atRunEnd++
		}
	}
	total := len(ranked) - atRunEnd
	staleNote := func() error {
		if stale == 0 {
			return nil
		}
		_, err := fmt.Fprintf(out, "\n%d older proposal(s) are hidden: their assets are no longer in the database "+
			"(it was reset since they were proposed), so they cannot be decided. Reset the review journal with "+
			"the database to clear them.\n", stale)
		return err
	}

	if len(ranked) == 0 {
		if _, err := fmt.Fprintln(out, "No proposals are awaiting review."); err != nil {
			return err
		}
		return staleNote()
	}

	heading := fmt.Sprintf("%d proposal(s) awaiting review", total)
	if atRunEnd > 0 {
		heading += fmt.Sprintf(", and %d merge(s) the enumeration applies when it ends", atRunEnd)
	}
	if _, err := fmt.Fprintf(out, "%s:\n\nMost pressing first: merges and identity corrections, then what brings "+
		"in the most assets, then the surest.\n", heading); err != nil {
		return err
	}
	for i, x := range ranked {
		if _, err := fmt.Fprint(out, "\n"+x.rankedText(i+1)); err != nil {
			return err
		}
	}
	return staleNote()
}

// listReviewProposals is amass review proposals: every proposal, or with
// pending only those awaiting a decision whose assets are still stored, the
// most pressing first.
func listReviewProposals(ctx context.Context, g assetReader, j *review.Journal, format string, pending bool,
	out io.Writer) error {
	if !pending {
		return listProposals(j, format, true, out)
	}
	if format == "json" {
		return pendingProposalsJSON(j, StoredIn(ctx, g), out)
	}
	return pendingProposalsLive(j, StoredIn(ctx, g), out)
}

// assetReader reads one stored asset.
type assetReader interface {
	GetAsset(ctx context.Context, id string) (graph.Asset, error)
}

// StoredIn is the EntityExists of the database g reads: an entity is gone
// only when the database says it holds no such row, so a lookup that fails
// for another reason does not hide a proposal. A nil g checks nothing.
func StoredIn(ctx context.Context, g assetReader) EntityExists {
	if g == nil {
		return nil
	}
	cache := map[string]bool{}
	return func(id string) bool {
		if v, ok := cache[id]; ok {
			return v
		}
		_, err := g.GetAsset(ctx, id)
		ok := err == nil || !missingEntity(err)
		cache[id] = ok
		return ok
	}
}

// missingEntity reports whether a lookup error means the entity is not
// stored, as the SQL backends report it.
func missingEntity(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || strings.Contains(strings.ToLower(err.Error()), "no rows")
}

// pendingProposalsJSON writes the ranked pending proposals as JSON.
func pendingProposalsJSON(j *review.Journal, exists EntityExists, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	ranked, stale, err := rankPending(j, exists)
	if err != nil {
		return err
	}
	entries := make([]rankedEntry, len(ranked))
	for i, x := range ranked {
		entries[i] = rankedEntry{Rank: i + 1, ID: x.rec.id, Kind: x.kind.name, Reason: x.reason(),
			Text: strings.TrimSpace(x.text)}
	}
	return writeJSON(out, map[string]any{"proposals": entries, "hidden": stale})
}

// pendingProposal finds a proposal no person has decided: one still
// pending, or one the trained model rejected on its own.
func pendingProposal(j *review.Journal, id, reviewer string) (review.OwnershipProposal, error) {
	if id == "" || reviewer == "" {
		return review.OwnershipProposal{}, errors.New("the proposal's ID and -reviewer are required")
	}

	state, err := j.OwnershipState()
	if err != nil {
		return review.OwnershipProposal{}, err
	}

	e, ok := state[id]
	if !ok {
		return review.OwnershipProposal{}, fmt.Errorf("no ownership proposal %s in the journal", id)
	}
	var by string
	if e.Outcome != nil {
		by = e.Outcome.Reviewer
	}
	if !review.PersonDecidable(e.Status, by) {
		return review.OwnershipProposal{}, fmt.Errorf("proposal %s is already %s", id, e.Status)
	}

	return e.Proposal, nil
}

// rejectProposal records a reviewer's rejection; nothing is written to the
// Asset Database.
func rejectProposal(j *review.Journal, id, reviewer string, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}

	if isMergeProposal(id) {
		return rejectMerge(j, id, reviewer, out)
	}
	if isIdentityProposal(id) {
		return rejectIdentity(j, id, reviewer, out)
	}
	if isPersonNamedProposal(id) {
		return rejectPersonNamed(j, id, reviewer, out)
	}
	if review.IsOrgNamedProposal(id) {
		return rejectOrgNamed(j, id, reviewer, out)
	}
	if review.IsScopeExpansion(id) {
		return decideScopeExpansion(j, id, review.ProposalRejected, reviewer, out)
	}
	if review.IsNameKindProposal(id) {
		return rejectNameKind(j, id, reviewer, false, out)
	}
	if isAccountProposal(id) {
		return rejectAccount(j, id, reviewer, out)
	}

	if _, err := pendingProposal(j, id, reviewer); err != nil {
		return err
	}
	if err := j.RecordOwnership(review.OwnershipOutcome{ProposalID: id, Status: review.ProposalRejected,
		Reviewer: reviewer}); err != nil {
		return err
	}

	_, err := fmt.Fprintf(out, "Rejected %s; nothing was written.\n", id)
	return err
}

// approveProposal writes a pending proposal's relationship with the
// amass-ai source and the proposal's score as confidence, then records the
// edge in the journal.
func approveProposal(ctx context.Context, w review.OwnershipWriter, j *review.Journal, id, reviewer string, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}

	p, err := pendingProposal(j, id, reviewer)
	if err != nil {
		return err
	}

	confidence := review.ProposalConfidence(p)
	edgeID, existed, err := w.ApplyOwnership(ctx, p.Edge, confidence)
	if err != nil {
		return fmt.Errorf("write %s: %w", p.Edge, err)
	}
	if err := j.RecordOwnership(review.OwnershipOutcome{ProposalID: id, Status: review.ProposalApplied,
		Reviewer: reviewer, EdgeID: edgeID}); err != nil {
		return fmt.Errorf("edge %s was written but the journal was not updated: %w", edgeID, err)
	}
	if existed {
		_, err = fmt.Fprintf(out, "Already recorded as edge %s: %s\n", edgeID, p.Edge)
		return err
	}

	_, err = fmt.Fprintf(out, "Wrote edge %s: %s (source %s, confidence %d)\n", edgeID, p.Edge,
		review.InferenceSource, confidence)
	return err
}

// ownershipRetractor removes a relationship written from a proposal.
type ownershipRetractor interface {
	RetractOwnership(ctx context.Context, edgeID string) (bool, error)
}

// retractProposal removes an applied proposal's amass-ai relationship and
// records the retraction, so automatic attribution never writes it again.
func retractProposal(ctx context.Context, r ownershipRetractor, j *review.Journal, id, reviewer string, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	if id == "" || reviewer == "" {
		return errors.New("the proposal's ID and -reviewer are required")
	}

	state, err := j.OwnershipState()
	if err != nil {
		return err
	}

	e, ok := state[id]
	if !ok {
		return fmt.Errorf("no ownership proposal %s in the journal", id)
	}
	if e.Status == review.ProposalRejected && e.Outcome != nil && review.IsAIReviewer(e.Outcome.Reviewer) {
		// undoing the model's rejection leaves the proposal for a person
		if err := j.RecordOwnership(review.OwnershipOutcome{ProposalID: id, Status: review.ProposalPending,
			Reviewer: reviewer}); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Retracted the automatic rejection of %s: it waits for review again, and no "+
			"model decides it. Approve it with `amass review approve %s`.\n", id, id)
		return err
	}
	if e.Status != review.ProposalApplied || e.Outcome == nil || e.Outcome.EdgeID == "" {
		return fmt.Errorf("proposal %s is %s, not applied", id, e.Status)
	}

	edgeID := e.Outcome.EdgeID
	removed, err := r.RetractOwnership(ctx, edgeID)
	if err != nil {
		return fmt.Errorf("retract edge %s: %w", edgeID, err)
	}
	if err := j.RecordOwnership(review.OwnershipOutcome{ProposalID: id, Status: review.ProposalRetracted,
		Reviewer: reviewer, EdgeID: edgeID}); err != nil {
		return err
	}
	if removed {
		_, err = fmt.Fprintf(out, "Removed edge %s: %s\n", edgeID, e.Proposal.Edge)
	} else {
		_, err = fmt.Fprintf(out, "Removed the %s source from edge %s; other sources also record it\n",
			review.InferenceSource, edgeID)
	}

	return err
}
