// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// MergedTag is a stored property, kept so a merge can be undone.
type MergedTag struct {
	Type     string          `json:"type"`
	Property json.RawMessage `json:"property"`
}

// MergedEdge is one of the duplicate's relationships and what the merge
// did with it.
type MergedEdge struct {
	// ID is the duplicate's original edge.
	ID string `json:"id"`
	// Outgoing reports whether the duplicate was the edge's source.
	Outgoing     bool            `json:"outgoing"`
	OtherID      string          `json:"other_id"`
	Label        string          `json:"label"`
	RelationType string          `json:"relation_type"`
	Relation     json.RawMessage `json:"relation"`
	Tags         []MergedTag     `json:"tags,omitempty"`
	// SurvivorEdgeID is the survivor's edge that now carries the
	// relationship. Created reports whether the merge created it; when it
	// already existed, AddedTagIDs are the tags the merge added to it.
	SurvivorEdgeID string   `json:"survivor_edge_id,omitempty"`
	Created        bool     `json:"created,omitempty"`
	AddedTagIDs    []string `json:"added_tag_ids,omitempty"`
	// Skipped says why the relationship was not moved, such as an edge
	// between the two merged organizations.
	Skipped string `json:"skipped,omitempty"`
}

// MergeRecord is everything a merge changed, so it can be undone.
type MergeRecord struct {
	SurvivorID  string `json:"survivor_id"`
	DuplicateID string `json:"duplicate_id"`
	// DuplicateAsset is the deleted organization's content.
	DuplicateAsset json.RawMessage `json:"duplicate_asset"`
	DuplicateTags  []MergedTag     `json:"duplicate_tags,omitempty"`
	// SurvivorTagIDs are the properties the merge added to the survivor.
	SurvivorTagIDs []string     `json:"survivor_tag_ids,omitempty"`
	Edges          []MergedEdge `json:"edges"`
	// FilledFields are the survivor's empty organization fields the merge
	// filled from the duplicate. Undoing the merge clears them again where
	// the repository can clear a field and the value is unchanged.
	FilledFields []string `json:"filled_fields,omitempty"`
	// FillError says why the fields could not be filled after the merge.
	FillError string `json:"fill_error,omitempty"`
	// NameEdges are the name claims (Organization --id--> Identifier) the
	// merge gave the survivor, so it keeps every name either record had.
	NameEdges []MergedEdge `json:"name_edges,omitempty"`
	// SurvivorBefore is the survivor's content before the merge showed the
	// duplicate's more complete name instead of its own; undoing the merge
	// puts its name back.
	SurvivorBefore json.RawMessage `json:"survivor_before,omitempty"`
}

// OrganizationMerger merges two organizations in the Asset Database and
// undoes a merge from its record.
type OrganizationMerger interface {
	MergeOrganizations(ctx context.Context, survivorID, duplicateID string, confidence int) (MergeRecord, error)
	UnmergeOrganizations(ctx context.Context, rec MergeRecord) (UnmergeResult, error)
}

// UnmergeResult is what undoing a merge restored.
type UnmergeResult struct {
	// RestoredID is the recreated duplicate, which has a new entity ID.
	RestoredID string `json:"restored_id"`
	// KeptFields are filled fields left on the survivor: changed since the
	// merge, or not clearable by the repository.
	KeptFields []string `json:"kept_fields,omitempty"`
}

// DuplicateProposal is a reviewed-before-written proposal to merge one
// organization into another.
type DuplicateProposal struct {
	ID          string   `json:"id"`
	Survivor    string   `json:"survivor"`
	SurvivorID  string   `json:"survivor_id"`
	Duplicate   string   `json:"duplicate"`
	DuplicateID string   `json:"duplicate_id"`
	Score       float64  `json:"score"`
	Decision    string   `json:"decision"`
	Signals     []string `json:"signals"`
	// SignalIDs are the catalog signals behind Signals, each once; `amass
	// review signals duplicates` explains them.
	SignalIDs []string  `json:"signal_ids,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// AtRunEnd says the merge's evidence lets the enumeration apply it when
	// it ends (lens.AutoMergeable), unless attribution is set to journal or
	// off: it waits for the run, not for a person.
	AtRunEnd bool `json:"at_run_end,omitempty"`
	// TurnedOn is the evidence (evidenceKey) on which a pending proposal
	// was last turned around to keep the other record; the same evidence
	// does not turn it again, so two searches that weigh one pair alike but
	// keep different records do not turn it on every run.
	TurnedOn string `json:"turned_on,omitempty"`
}

// DuplicateOutcome records a decision on a merge proposal. An applied
// merge carries its record; a retracted one the restored organization.
type DuplicateOutcome struct {
	ProposalID string       `json:"proposal_id"`
	Status     string       `json:"status"`
	Reviewer   string       `json:"reviewer"`
	Merge      *MergeRecord `json:"merge,omitempty"`
	RestoredID string       `json:"restored_id,omitempty"`
	KeptFields []string     `json:"kept_fields,omitempty"`
	At         time.Time    `json:"at"`
	Answered
}

// DuplicateEntry is a merge proposal with its latest outcome.
type DuplicateEntry struct {
	Proposal DuplicateProposal `json:"proposal"`
	Status   string            `json:"status"`
	Outcome  *DuplicateOutcome `json:"outcome,omitempty"`
}

// DuplicatePrefix starts every merge proposal ID.
const DuplicatePrefix = "dup-"

// DuplicateProposalID is a stable identifier for merging two organizations.
// It is built from their keys, which survive an undone merge (the restored
// organization gets a new entity ID), so a rejected or undone merge is
// recognized and never applied again. It does not depend on which one
// survives.
func DuplicateProposalID(a, b graph.Asset) string {
	ids := []string{proposalKey(a), proposalKey(b)}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(ids[0] + "\x00" + ids[1]))
	return DuplicatePrefix + hex.EncodeToString(sum[:8])
}

func proposalKey(a graph.Asset) string {
	if a.Key != "" {
		return a.Type + ":" + a.Key
	}

	return a.ID
}

// DuplicateProposals turns a duplicate report's propose and review
// candidates into proposals. Weak candidates are only reported.
func DuplicateProposals(r lens.DuplicateReport) []DuplicateProposal {
	var out []DuplicateProposal
	now := time.Now().UTC()
	for _, c := range r.Candidates {
		if c.Decision == lens.GapWeak {
			continue
		}

		p := DuplicateProposal{ID: DuplicateProposalID(c.Survivor, c.Duplicate),
			Survivor: graph.AssetLabel(c.Survivor), SurvivorID: c.Survivor.ID, Duplicate: graph.AssetLabel(c.Duplicate),
			DuplicateID: c.Duplicate.ID, Score: c.Score, Decision: c.Decision, CreatedAt: now,
			AtRunEnd: c.Decision == lens.GapPropose && lens.AutoMergeable(c.Signals)}
		for _, s := range c.Signals {
			def, _ := lens.DuplicateSignal(s.Signal)
			line := def.Title + ": " + s.Via
			if s.Declared {
				// why a registry identity does not apply the merge by itself
				line += " (declared for one of them only by its own page)"
			}
			p.Signals = append(p.Signals, line)
			if !slices.Contains(p.SignalIDs, s.Signal) {
				p.SignalIDs = append(p.SignalIDs, s.Signal)
			}
		}

		out = append(out, p)
	}

	return out
}

// SubmitDuplicates records proposals not already in the journal and
// returns the ones it added. A proposal still pending that a later search
// finds on stronger evidence (a higher score or a signal it lacked) is
// recorded again, so its evidence and score are the latest: an identifier
// stored after the first search, such as a registry ID, is not lost.
func (j *Journal) SubmitDuplicates(proposals []DuplicateProposal) ([]DuplicateProposal, error) {
	state, err := j.DuplicateState()
	if err != nil {
		return nil, err
	}
	asked := j.pairsAsked()

	var added []DuplicateProposal
	for _, p := range proposals {
		if p.ID == "" || p.SurvivorID == "" || p.DuplicateID == "" {
			return added, errors.New("merge proposal needs an ID and two organizations")
		}
		if e, ok := state[p.ID]; ok {
			if e.Status != ProposalPending || !strongerProposal(e.Proposal, p) {
				continue
			}
			p.CreatedAt, p.TurnedOn = e.Proposal.CreatedAt, e.Proposal.TurnedOn
			if p.SurvivorID != e.Proposal.SurvivorID {
				p.TurnedOn = evidenceKey(p)
			}
			if err := j.append("duplicate_proposal", p); err != nil {
				return added, err
			}
			continue
		}
		// one question about two organizations offers every answer: they are
		// asked about once, and not after a person said they are unrelated
		if !p.AtRunEnd && !IsPersonMerge(p.ID) {
			if known, err := asked(p.SurvivorID, p.DuplicateID, p.ID); err != nil {
				return added, err
			} else if known {
				continue
			}
		}
		if err := j.append("duplicate_proposal", p); err != nil {
			return added, err
		}

		added = append(added, p)
	}

	return added, nil
}

// RecordDuplicate records a decision on a merge proposal.
func (j *Journal) RecordDuplicate(o DuplicateOutcome) error {
	if o.ProposalID == "" || o.Reviewer == "" {
		return errors.New("proposal ID and reviewer required")
	}
	switch o.Status {
	case ProposalRejected:
	case ProposalApplied:
		if o.Merge == nil {
			return errors.New("an applied merge records what it changed")
		}
	case ProposalRetracted:
		if o.RestoredID == "" {
			return errors.New("a retracted merge records the restored organization")
		}
	default:
		return fmt.Errorf("invalid merge status %q", o.Status)
	}

	o.At = time.Now().UTC()
	return j.append("duplicate_outcome", o)
}

// DuplicateState replays the journal into each merge proposal's current
// status. A missing journal is empty.
func (j *Journal) DuplicateState() (map[string]*DuplicateEntry, error) {
	lines, err := j.History()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]*DuplicateEntry{}, nil
		}

		return nil, err
	}
	return duplicateStateOf(lines)
}

// duplicateStateOf works out the merge proposals' state from journal lines.
func duplicateStateOf(lines []json.RawMessage) (map[string]*DuplicateEntry, error) {
	state := map[string]*DuplicateEntry{}
	for _, line := range lines {
		var rec struct {
			Kind string          `json:"kind"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, err
		}
		switch rec.Kind {
		case "duplicate_proposal":
			var p DuplicateProposal
			if err := json.Unmarshal(rec.Data, &p); err != nil {
				return nil, err
			}
			if e, ok := state[p.ID]; !ok {
				state[p.ID] = &DuplicateEntry{Proposal: p, Status: ProposalPending}
			} else if e.Status == ProposalPending {
				// a pending proposal found again on stronger evidence
				e.Proposal = p
			}
		case "duplicate_outcome":
			var o DuplicateOutcome
			if err := json.Unmarshal(rec.Data, &o); err != nil {
				return nil, err
			}
			if e, ok := state[o.ProposalID]; ok {
				e.Status, e.Outcome = o.Status, &o
			}
		}
	}

	// pending merges reach the records earlier merges moved them to
	r := readRedirects(lines)
	var items []pendingItem
	for id, e := range state {
		if e.Status != ProposalPending {
			continue
		}
		p := &e.Proposal
		dup, survivor := p.DuplicateID, p.SurvivorID
		moved := r.redirected(&p.SurvivorID, &p.DuplicateID)
		if p.DuplicateID != dup && p.SurvivorID == survivor {
			// the duplicate was merged into a record an applied merge
			// kept: that record stays, and the other joins it
			p.SurvivorID, p.DuplicateID = p.DuplicateID, p.SurvivorID
			p.Survivor, p.Duplicate = p.Duplicate, p.Survivor
		}
		pair := []string{p.SurvivorID, p.DuplicateID}
		slices.Sort(pair)
		items = append(items, pendingItem{id: id, key: strings.Join(pair, "|"),
			collapsed: p.SurvivorID == p.DuplicateID, created: p.CreatedAt, moved: moved})
	}
	markSuperseded(items, func(id, by string, at time.Time) {
		state[id].Status = ProposalSuperseded
		state[id].Outcome = &DuplicateOutcome{ProposalID: id, Status: ProposalSuperseded, Reviewer: SupersededBy(by),
			At: at}
	})

	return state, nil
}

// DuplicateEntries lists the journal's merge proposals, pending first,
// then by score.
func (j *Journal) DuplicateEntries() ([]DuplicateEntry, error) {
	state, err := j.DuplicateState()
	if err != nil {
		return nil, err
	}

	out := make([]DuplicateEntry, 0, len(state))
	for _, e := range state {
		out = append(out, *e)
	}

	sort.Slice(out, func(a, b int) bool {
		pa, pb := out[a].Status == ProposalPending, out[b].Status == ProposalPending
		if pa != pb {
			return pa
		}
		if out[a].Proposal.Score != out[b].Proposal.Score {
			return out[a].Proposal.Score > out[b].Proposal.Score
		}

		return out[a].Proposal.ID < out[b].Proposal.ID
	})
	return out, nil
}

// InstitutionMerges returns the IDs of the pending organization merge
// proposals that join orgID's records into one institution: those of the
// pending merges linked to it, directly or through another record, sorted.
// Approving one merge approves them with it (amass review approve, unless
// -only).
func InstitutionMerges(j *Journal, orgID string) []string {
	state, err := j.DuplicateState()
	if err != nil {
		return nil
	}
	return institutionMerges(state, orgID)
}

func institutionMerges(state map[string]*DuplicateEntry, orgID string) []string {
	parent := map[string]string{}
	var root func(string) string
	root = func(id string) string {
		p, ok := parent[id]
		if !ok || p == id {
			return id
		}
		r := root(p)
		parent[id] = r
		return r
	}
	var pending []*DuplicateEntry
	for id, e := range state {
		p := e.Proposal
		if e.Status != ProposalPending || IsPersonMerge(id) || p.SurvivorID == "" || p.DuplicateID == "" {
			continue
		}
		// a department or an affiliate waits for its own answer
		if best := lens.BestFit(p.Duplicate, p.Survivor, p.SignalIDs); best != "" && best != lens.FitSame {
			continue
		}
		pending = append(pending, e)
		if a, b := root(p.DuplicateID), root(p.SurvivorID); a != b {
			parent[a] = b
		}
	}
	var out []string
	for _, e := range pending {
		if root(e.Proposal.SurvivorID) == root(orgID) {
			out = append(out, e.Proposal.ID)
		}
	}
	sort.Strings(out)
	return out
}

// FormatDuplicateEntries renders merge proposals for review.
func FormatDuplicateEntries(entries []DuplicateEntry) string {
	if len(entries) == 0 {
		return "No merge proposals in the journal.\n"
	}

	byID := make(map[string]*DuplicateEntry, len(entries))
	for i := range entries {
		byID[entries[i].Proposal.ID] = &entries[i]
	}

	var b strings.Builder
	for i, e := range entries {
		if i > 0 {
			b.WriteString("\n")
		}

		p := e.Proposal
		fmt.Fprintf(&b, "%s  %s (%s, score %.2f)\n", p.ID, strings.ToUpper(e.Status), p.Decision, p.Score)
		fmt.Fprintf(&b, "  merge %s [%s] into %s [%s]\n", p.Duplicate, p.DuplicateID, p.Survivor, p.SurvivorID)
		if e.Status == ProposalPending && !IsPersonMerge(p.ID) {
			if more := slices.DeleteFunc(institutionMerges(byID, p.SurvivorID),
				func(id string) bool { return id == p.ID }); len(more) > 0 {
				fmt.Fprintf(&b, "  and %d more of the same institution, approved with it (-only for just this one): %s\n",
					len(more), strings.Join(more, ", "))
			}
		}
		if e.Status == ProposalPending && p.AtRunEnd {
			b.WriteString("  applied automatically when the enumeration ends (unless attribution is journal or off); " +
				"approve or reject it to decide it now\n")
		}
		b.WriteString(fitChoices(e))
		for _, s := range p.Signals {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
		if o := e.Outcome; o != nil {
			switch o.Status {
			case ProposalApplied:
				moved := 0
				if o.Merge != nil {
					for _, m := range o.Merge.Edges {
						if m.Skipped == "" {
							moved++
						}
					}
				}
				fmt.Fprintf(&b, "  merged by %s at %s: %d relationships moved\n", o.Reviewer,
					o.At.Format(time.RFC3339), moved)
				if o.Merge != nil && len(o.Merge.FilledFields) > 0 {
					fmt.Fprintf(&b, "  filled %s from the duplicate\n", strings.Join(o.Merge.FilledFields, ", "))
				}
			case ProposalRetracted:
				fmt.Fprintf(&b, "  undone by %s at %s: restored as [%s]\n", o.Reviewer, o.At.Format(time.RFC3339),
					o.RestoredID)
				if len(o.KeptFields) > 0 {
					fmt.Fprintf(&b, "  %s [%s] keeps %s filled by the merge\n", p.Survivor, p.SurvivorID,
						strings.Join(o.KeptFields, ", "))
				}
			default:
				fmt.Fprintf(&b, "  %s by %s at %s\n", o.Status, o.Reviewer, o.At.Format(time.RFC3339))
				b.WriteString(o.text())
			}
		}
	}

	return b.String()
}

// MergeConfidence is the source confidence written on relationships a
// merge moves: the proposal's score as a percentage.
func MergeConfidence(p DuplicateProposal) int {
	return int(math.Round(math.Max(0, math.Min(1, p.Score)) * 100))
}

// ApplyMerge merges a pending proposal's duplicate into its survivor and
// records the merge, so it can be undone.
func ApplyMerge(ctx context.Context, m OrganizationMerger, j *Journal, p DuplicateProposal,
	reviewer string) (MergeRecord, error) {
	rec, err := m.MergeOrganizations(ctx, p.SurvivorID, p.DuplicateID, MergeConfidence(p))
	if err != nil {
		return rec, fmt.Errorf("merge %s [%s] into %s [%s]: %w", p.Duplicate, p.DuplicateID, p.Survivor,
			p.SurvivorID, err)
	}
	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: p.ID, Status: ProposalApplied, Reviewer: reviewer,
		Merge: &rec}); err != nil {
		return rec, fmt.Errorf("%s was merged but the journal was not updated: %w", p.Duplicate, err)
	}

	return rec, nil
}

// strongerProposal reports whether p, found again, should replace the
// recorded proposal: a higher score, the other record kept on no weaker
// evidence, or a signal it did not have.
func strongerProposal(recorded, p DuplicateProposal) bool {
	if p.Score > recorded.Score || p.AtRunEnd && !recorded.AtRunEnd {
		return true
	}
	// the same pair found again on no weaker evidence, now choosing the
	// other record to keep: the survivor rules changed since (a renamed
	// organization keeps its current record), so the newer choice stands,
	// unless the proposal was turned around on this same evidence before
	if p.SurvivorID != recorded.SurvivorID && p.Score == recorded.Score {
		return evidenceKey(p) != recorded.TurnedOn
	}
	for _, id := range p.SignalIDs {
		if !slices.Contains(recorded.SignalIDs, id) {
			return true
		}
	}
	return false
}

// evidenceKey names the evidence a merge proposal rests on: its score, its
// signals and what they say.
func evidenceKey(p DuplicateProposal) string {
	ids := slices.Clone(p.SignalIDs)
	slices.Sort(ids)
	said := slices.Clone(p.Signals)
	slices.Sort(said)
	return fmt.Sprintf("%.4f|%s|%s", p.Score, strings.Join(ids, ","), strings.Join(said, "\x00"))
}
