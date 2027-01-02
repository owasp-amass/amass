// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// Three kinds of proposal ask about two organizations: a merge, an org_unit
// or subsidiary relation found by the family and operator lenses, and one
// found by a correlator. Whatever was proposed, the question a person can
// answer is how the two relate (lens.Fit): each answer is recorded as what
// it is, a merge or a relation, and a proposal answered otherwise than it
// proposed is rejected with the answer beside it.

// ProposalKindAffiliate marks a proposal to record two organizations as
// affiliated.
const ProposalKindAffiliate = "affiliate"

// FitUnrelated is recorded with the rejection of a question about two
// organizations: they are not related, and Amass does not ask again.
const FitUnrelated = "unrelated"

// OrgPairPrefix starts the ID of a question about two organizations that a
// person asks and Amass did not: pair-<subject's ID>-<other's ID>.
const OrgPairPrefix = "pair-"

// OrgPairID is the ID of a person's own question about two organizations.
func OrgPairID(subjectID, otherID string) string { return OrgPairPrefix + subjectID + "-" + otherID }

// Answered is what an outcome keeps of an answer that is not what the
// proposal proposed: As the answer, and Instead the proposal that records it.
type Answered struct {
	As      string `json:"as,omitempty"`
	Instead string `json:"instead,omitempty"`
}

// text says how the question was answered, for the listings.
func (a Answered) text() string {
	switch {
	case a.As == FitUnrelated:
		return "  answered: the two are not related\n"
	case a.Instead != "":
		return fmt.Sprintf("  answered: %s, recorded by %s\n", strings.ReplaceAll(a.As, "_", " "), a.Instead)
	}
	return ""
}

// OrgQuestion is a question about how one organization relates to another.
type OrgQuestion struct {
	ID        string
	Subject   string
	SubjectID string
	Other     string
	OtherID   string
	// Proposed is the answer the proposal proposes; empty for a person's own
	// question.
	Proposed lens.Fit
	// Best is the answer the names and the evidence suggest, if any.
	Best     lens.Fit
	Status   string
	Signals  []string
	Evidence []string
	Witness  []graph.WitnessEdge
	Score    float64
	answer   Answered
}

// questionOfMerge, questionOfOwnership and questionOfRelation read a
// proposal as a question about two organizations, false when it is not one.
func questionOfMerge(e DuplicateEntry) (OrgQuestion, bool) {
	p := e.Proposal
	if IsPersonMerge(p.ID) {
		return OrgQuestion{}, false
	}
	q := OrgQuestion{ID: p.ID, Subject: p.Duplicate, SubjectID: p.DuplicateID, Other: p.Survivor, OtherID: p.SurvivorID,
		Proposed: lens.FitSame, Best: lens.BestFit(p.Duplicate, p.Survivor, p.SignalIDs), Status: e.Status,
		Signals: p.Signals, Score: p.Score}
	if e.Outcome != nil {
		q.answer = e.Outcome.Answered
	}
	return q, true
}

func questionOfOwnership(e OwnershipEntry) (OrgQuestion, bool) {
	p := e.Proposal
	fit := lens.FitOfRelation(p.Edge.Label)
	if p.Kind == "" || fit == "" {
		return OrgQuestion{}, false
	}
	q := OrgQuestion{ID: p.ID, Subject: p.Asset, SubjectID: p.AssetID, Other: p.Owner, OtherID: p.OwnerID, Proposed: fit,
		Best: fit, Status: e.Status, Signals: p.Signals, Evidence: p.Evidence, Witness: p.Witness, Score: p.Score}
	if e.Outcome != nil {
		q.answer = e.Outcome.Answered
	}
	return q, true
}

func questionOfRelation(e RelationEntry) (OrgQuestion, bool) {
	p := e.Proposal
	fit := lens.FitOfRelation(p.Label)
	if fit == "" || p.ToID == "" || p.ParentID() == "" {
		return OrgQuestion{}, false
	}
	return OrgQuestion{ID: p.ID, Subject: p.To, SubjectID: p.ToID, Other: p.Parent(), OtherID: p.ParentID(), Proposed: fit,
		Best: fit, Status: e.Status, Signals: p.Signals, Evidence: p.EvidenceIDs, Witness: p.Witness,
		Score: float64(p.Confidence) / 100, answer: e.Answer}, true
}

// OrgQuestionOf is what a merge, ownership or relation entry asks about two
// organizations, false when the entry asks something else.
func OrgQuestionOf(entry any) (OrgQuestion, bool) {
	switch e := entry.(type) {
	case DuplicateEntry:
		return questionOfMerge(e)
	case OwnershipEntry:
		return questionOfOwnership(e)
	case RelationEntry:
		return questionOfRelation(e)
	}
	return OrgQuestion{}, false
}

// fitChoices names the answers a waiting question about two organizations
// takes besides the one it proposes, for the listings.
func fitChoices(entry any) string {
	q, ok := OrgQuestionOf(entry)
	if !ok || q.Status != ProposalPending {
		return ""
	}
	var others []string
	for _, f := range lens.Fits {
		if f != q.Proposed {
			others = append(others, string(f))
		}
	}
	best := ""
	if q.Best != "" {
		best = "; " + string(q.Best) + " fits best"
	}
	return fmt.Sprintf("  how they relate, if not %s: %s (approve with -as), or reject when unrelated%s\n  another organization than these: approve with -under\n", q.Proposed,
		strings.Join(others, ", "), best)
}

// OrgQuestions are the journal's questions about two organizations.
func (j *Journal) OrgQuestions() ([]OrgQuestion, error) {
	merges, err := j.DuplicateEntries()
	if err != nil {
		return nil, err
	}
	owned, err := j.OwnershipEntries()
	if err != nil {
		return nil, err
	}
	relations, err := j.RelationEntries("")
	if err != nil {
		return nil, err
	}
	var out []OrgQuestion
	keep := func(q OrgQuestion, ok bool) {
		if ok {
			out = append(out, q)
		}
	}
	for _, e := range merges {
		keep(questionOfMerge(e))
	}
	for _, e := range owned {
		keep(questionOfOwnership(e))
	}
	for _, e := range relations {
		keep(questionOfRelation(e))
	}
	return out, nil
}

// OrgPair is a person's own question, by its ID (OrgPairID), with the
// organizations' IDs for names.
func OrgPair(id string) (OrgQuestion, error) {
	subject, other, ok := strings.Cut(strings.TrimPrefix(id, OrgPairPrefix), "-")
	if !ok || subject == "" || other == "" || subject == other {
		return OrgQuestion{}, fmt.Errorf("%s does not name two organizations", id)
	}
	return OrgQuestion{ID: id, Subject: subject, SubjectID: subject, Other: other, OtherID: other,
		Status: ProposalPending}, nil
}

// OrgQuestion finds a question about two organizations by its ID: a
// proposal's, or one a person asks (OrgPairID); false for any other ID.
func (j *Journal) OrgQuestion(id string) (OrgQuestion, bool, error) {
	if strings.HasPrefix(id, OrgPairPrefix) {
		q, err := OrgPair(id)
		return q, err == nil, err
	}
	all, err := j.OrgQuestions()
	if err != nil {
		return OrgQuestion{}, false, err
	}
	for _, q := range all {
		if q.ID == id {
			return q, true, nil
		}
	}
	return OrgQuestion{}, false, nil
}

// pairKey names two organizations whichever comes first.
func pairKey(a, b string) string { return min(a, b) + "|" + max(a, b) }

// pairsAsked tells whether two organizations need no new question: another
// proposal than self already asks how they relate, which offers every
// answer, or a person said that they are not related. The journal is read
// at the first question.
func (j *Journal) pairsAsked() func(a, b, self string) (bool, error) {
	var waiting map[string]string
	var unrelated map[string]bool
	return func(a, b, self string) (bool, error) {
		if waiting == nil {
			all, err := j.OrgQuestions()
			if err != nil {
				return false, err
			}
			waiting, unrelated = map[string]string{}, map[string]bool{}
			for _, q := range all {
				switch k := pairKey(q.SubjectID, q.OtherID); {
				case q.Status == ProposalPending:
					waiting[k] = q.ID
				case q.Status == ProposalRejected && q.answer.As == FitUnrelated:
					unrelated[k] = true
				}
			}
		}
		k := pairKey(a, b)
		return unrelated[k] || waiting[k] != "" && waiting[k] != self, nil
	}
}

// fitProposal is the proposal that records an answer that is a relation.
func (q OrgQuestion) fitProposal(fit lens.Fit) (OwnershipProposal, error) {
	label, fromOther := fit.Relation()
	if label == "" {
		return OwnershipProposal{}, fmt.Errorf("%q is not a relation between two organizations", fit)
	}
	from, fromID, to, toID := q.Subject, q.SubjectID, q.Other, q.OtherID
	if fromOther {
		from, fromID, to, toID = q.Other, q.OtherID, q.Subject, q.SubjectID
	}
	edge := lens.ProposedEdge{FromID: fromID, FromType: "Organization", From: from, Label: label,
		RelationType: "SimpleRelation", ToID: toID, ToType: "Organization", To: to}
	return OwnershipProposal{ID: ProposalID(edge), Kind: label, Owner: from, OwnerID: fromID, Asset: to, AssetID: toID,
		AssetType: "Organization", Edge: edge, Score: q.Score, Decision: lens.GapReview, Signals: q.Signals,
		Evidence: q.Evidence, Witness: q.Witness, CreatedAt: time.Now().UTC()}, nil
}

// answeredConfidence is written on a relation a person chose: it is their
// word, and not the evidence's score.
const answeredConfidence = 90

// OrgFitWriter records how two organizations relate.
type OrgFitWriter interface {
	OrganizationMerger
	OwnershipWriter
	graph.Graph
}

// RecordOrgFit records a person's answer to a question about two
// organizations, where it is not what was proposed: the relation or the
// merge that says so, and the rejection of the proposal it answers. It
// returns the ID of what records the answer, which can be retracted.
func RecordOrgFit(ctx context.Context, w OrgFitWriter, j *Journal, q OrgQuestion, fit lens.Fit,
	reviewer string) (string, error) {
	if j == nil || reviewer == "" {
		return "", errors.New("a journal and a reviewer are required")
	}
	if q.Status != ProposalPending {
		return "", fmt.Errorf("proposal %s is already %s", q.ID, q.Status)
	}
	var recorded string
	var err error
	if fit == lens.FitSame {
		recorded, err = q.merge(ctx, w, j, reviewer)
	} else {
		recorded, err = q.relate(ctx, w, j, fit, reviewer)
	}
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(q.ID, OrgPairPrefix) {
		return recorded, nil
	}
	return recorded, j.RejectOrgQuestion(q.ID, reviewer, Answered{As: string(fit), Instead: recorded})
}

// RejectOrgQuestion records that a question about two organizations was not
// answered as it proposed.
func (j *Journal) RejectOrgQuestion(id, reviewer string, a Answered) error {
	merges, err := j.DuplicateState()
	if err != nil {
		return err
	}
	if _, ok := merges[id]; ok {
		return j.RecordDuplicate(DuplicateOutcome{ProposalID: id, Status: ProposalRejected, Reviewer: reviewer, Answered: a})
	}
	owned, err := j.OwnershipState()
	if err != nil {
		return err
	}
	if _, ok := owned[id]; ok {
		return j.RecordOwnership(OwnershipOutcome{ProposalID: id, Status: ProposalRejected, Reviewer: reviewer, Answered: a})
	}
	return j.RecordRelation(RelationOutcome{ProposalID: id, Status: ProposalRejected, Reviewer: reviewer, Answered: a})
}

// relate writes the relation that records an answer.
func (q OrgQuestion) relate(ctx context.Context, w OrgFitWriter, j *Journal, fit lens.Fit, reviewer string) (string,
	error) {
	p, err := q.fitProposal(fit)
	if err != nil {
		return "", err
	}
	// recorded whatever was asked about the two before
	if state, err := j.OwnershipState(); err != nil {
		return "", err
	} else if e, ok := state[p.ID]; !ok {
		if err := j.append("ownership_proposal", p); err != nil {
			return "", err
		}
	} else if e.Status == ProposalApplied {
		return "", fmt.Errorf("%s is recorded already, by %s", p.Edge, p.ID)
	}
	edgeID, _, err := w.ApplyOwnership(ctx, p.Edge, answeredConfidence)
	if err != nil {
		return "", fmt.Errorf("write %s: %w", p.Edge, err)
	}
	if err := j.RecordOwnership(OwnershipOutcome{ProposalID: p.ID, Status: ProposalApplied, Reviewer: reviewer,
		EdgeID: edgeID}); err != nil {
		return "", fmt.Errorf("edge %s was written but the journal was not updated: %w", edgeID, err)
	}
	return p.ID, nil
}

// merge joins the two records, keeping the one the duplicate search would.
func (q OrgQuestion) merge(ctx context.Context, w OrgFitWriter, j *Journal, reviewer string) (string, error) {
	var pair []graph.Asset
	for _, id := range []string{q.OtherID, q.SubjectID} {
		a, err := w.GetAsset(ctx, id)
		if err != nil {
			return "", fmt.Errorf("organization %s: %w", id, err)
		}
		pair = append(pair, a)
	}
	kept, joined, err := lens.SurvivorOf(ctx, w, pair[0], pair[1])
	if err != nil {
		return "", err
	}
	p := DuplicateProposal{ID: DuplicateProposalID(kept, joined), Survivor: graph.AssetLabel(kept), SurvivorID: kept.ID,
		Duplicate: graph.AssetLabel(joined), DuplicateID: joined.ID, Score: answeredConfidence / 100.0,
		Decision: lens.GapReview, Signals: []string{"a person said they are one organization"}, CreatedAt: time.Now().UTC()}
	// recorded whatever was asked about the two before
	if state, err := j.DuplicateState(); err != nil {
		return "", err
	} else if _, ok := state[p.ID]; !ok {
		if err := j.append("duplicate_proposal", p); err != nil {
			return "", err
		}
	}
	_, err = ApplyMerge(ctx, w, j, p, reviewer)
	return p.ID, err
}

// WebsiteUnitProposals turns organizations whose website is part of
// another's into questions for review.
func WebsiteUnitProposals(found []lens.WebsiteUnit) []OwnershipProposal {
	out := make([]OwnershipProposal, 0, len(found))
	for _, f := range found {
		q := OrgQuestion{Subject: graph.AssetLabel(f.Unit), SubjectID: f.Unit.ID, Other: graph.AssetLabel(f.Parent),
			OtherID: f.Parent.ID, Signals: f.Signals, Witness: f.Witness, Evidence: []string{"website: " + f.URL}}
		if p, err := q.fitProposal(f.Fit); err == nil {
			out = append(out, p)
		}
	}
	return out
}
