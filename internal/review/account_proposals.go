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
	"os"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamacct "github.com/owasp-amass/open-asset-model/account"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// AccountProposal is a reviewed-before-written proposal to record a platform
// account an organization controls: one the accounts lens computed from a
// stored profile URL (the evidence), which becomes an Account asset only
// when a reviewer accepts the proposal (ai-design-principles.md, principle
// 9), or a lead the username collector stored (AccountID), a profile that
// only shares a handle from the organization's footprint, which accepting
// verifies and links to the organization.
type AccountProposal struct {
	ID          string `json:"id"`
	Owner       string `json:"owner"`
	OwnerID     string `json:"owner_id"`
	Platform    string `json:"platform"`
	AccountType string `json:"account_type"`
	Handle      string `json:"handle"`
	// EvidenceURL is the profile URL the account was derived from, and
	// EvidenceID its stored URL asset.
	EvidenceURL string    `json:"evidence_url"`
	EvidenceID  string    `json:"evidence_id,omitempty"`
	Confidence  int       `json:"confidence"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	// AccountID is the stored Account of a lead; Advice is what the main
	// model judged of it, when it was asked (lens.AccountEntry.Relevance).
	AccountID string `json:"account_id,omitempty"`
	Advice    string `json:"advice,omitempty"`
	// ModelRelevance, ModelBy and ModelConfidence are that judgment's
	// parts, and Features what the lead was judged on, the labels' features
	// for the account-relevance classifier.
	ModelRelevance  string             `json:"model_relevance,omitempty"`
	ModelBy         string             `json:"model_by,omitempty"`
	ModelConfidence int                `json:"model_confidence,omitempty"`
	Features        map[string]float64 `json:"features,omitempty"`
}

// AccountOutcome records a reviewer's decision on an account proposal, and the
// stored edge it created when applied.
type AccountOutcome struct {
	ProposalID string `json:"proposal_id"`
	Status     string `json:"status"`
	Reviewer   string `json:"reviewer"`
	EdgeID     string `json:"edge_id,omitempty"`
	// TagIDs are the properties applying a lead added to its Account
	// (verified by review), which a retraction removes.
	TagIDs []string  `json:"tag_ids,omitempty"`
	At     time.Time `json:"at"`
}

// AccountProposalID is a stable identifier for an organization's account on a
// platform, so the same account is not proposed twice.
func AccountProposalID(ownerID, platform, handle string) string {
	sum := sha256.Sum256([]byte(ownerID + "\x00" + strings.ToLower(platform) + "\x00" + strings.ToLower(handle)))
	return "acct-" + hex.EncodeToString(sum[:8])
}

// AccountProposals turns an accounts-lens report into proposals, attributed
// to the subject's owning organization: one per account recognized from a
// catalogued platform URL, and one per lead the username collector stored
// under one of the organization's handles, with what the main model judged
// of it as advice. Accounts a collector verified are observations, not
// conclusions to review; people's accounts and leads are not the
// organization's; and a lead with nothing in common with the scope is left
// by rule, so none of those is proposed.
func AccountProposals(r lens.AccountsReport) []AccountProposal {
	if r.OwnerID == "" {
		return nil
	}

	var out []AccountProposal
	now := time.Now().UTC()
	for _, a := range r.Accounts {
		if a.Platform == "" || a.Handle == "" {
			continue
		}
		if a.AccountID != "" {
			if p, ok := leadProposal(r, a, now); ok {
				out = append(out, p)
			}
			continue
		}
		out = append(out, AccountProposal{
			ID:          AccountProposalID(r.OwnerID, a.Platform, a.Handle),
			Owner:       r.Owner,
			OwnerID:     r.OwnerID,
			Platform:    a.Platform,
			AccountType: a.Type,
			Handle:      a.Handle,
			EvidenceURL: a.URL,
			EvidenceID:  a.URLID,
			Confidence:  90,
			Status:      ProposalPending,
			CreatedAt:   now,
		})
	}

	return out
}

// leadProposal proposes a stored lead under one of the organization's
// handles that something may tie to the scope.
func leadProposal(r lens.AccountsReport, a lens.AccountEntry, now time.Time) (AccountProposal, bool) {
	if a.Status != lens.AccountLead || (a.Seed != "" && a.Seed != semantics.SeedOrganization) ||
		strings.HasPrefix(a.Relevance, LeadLeftByRule) {
		return AccountProposal{}, false
	}
	return LeadProposal(r.Owner, r.OwnerID, a, now), true
}

// LeadProposal is the account proposal for a lead stored under one of an
// organization's handles, with what was judged of it.
func LeadProposal(owner, ownerID string, a lens.AccountEntry, now time.Time) AccountProposal {
	return AccountProposal{ID: AccountProposalID(ownerID, a.Platform, a.Handle), Owner: owner,
		OwnerID: ownerID, Platform: a.Platform, AccountType: a.Type, Handle: a.Handle, EvidenceURL: a.URL,
		EvidenceID: a.URLID, Confidence: 90, Status: ProposalPending, CreatedAt: now, AccountID: a.AccountID,
		Advice: a.Relevance, ModelRelevance: a.RelevanceAnswer, ModelBy: a.RelevanceBy,
		ModelConfidence: a.RelevanceConfidence, Features: a.RelevanceFeatures}
}

// LeadLeftByRule begins the judgment of a lead the rules left a lead without
// asking the main model: nothing in it has anything in common with the scope.
const LeadLeftByRule = "unrelated by rule"

// accountProposalIDs returns the IDs of the account proposals already in the
// journal, so SubmitAccounts does not record a duplicate.
func (j *Journal) accountProposalIDs() (map[string]bool, error) {
	ids := map[string]bool{}
	hist, err := j.History()
	if errors.Is(err, os.ErrNotExist) {
		return ids, nil
	}
	if err != nil {
		return nil, err
	}

	for _, raw := range hist {
		var rec struct {
			Kind string `json:"kind"`
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &rec) == nil && rec.Kind == "account_proposal" && rec.Data.ID != "" {
			ids[rec.Data.ID] = true
		}
	}
	return ids, nil
}

// SubmitAccounts records the account proposals not already in the journal and
// returns the ones it added.
func (j *Journal) SubmitAccounts(proposals []AccountProposal) ([]AccountProposal, error) {
	seen, err := j.accountProposalIDs()
	if err != nil {
		return nil, err
	}

	var added []AccountProposal
	for _, p := range proposals {
		if p.ID == "" || p.OwnerID == "" || p.Handle == "" {
			return added, errors.New("account proposal needs an ID, owner and handle")
		}
		if seen[p.ID] {
			continue
		}
		if err := j.append("account_proposal", p); err != nil {
			return added, err
		}
		seen[p.ID] = true
		added = append(added, p)
	}

	return added, nil
}

// RecordAccount records a reviewer's decision on an account proposal, and the
// stored edge it created when applied.
func (j *Journal) RecordAccount(o AccountOutcome) error {
	if o.ProposalID == "" || o.Reviewer == "" {
		return errors.New("proposal ID and reviewer required")
	}
	if o.Status != ProposalApplied && o.Status != ProposalRejected && o.Status != ProposalRetracted &&
		(o.Status != ProposalPending || IsAIReviewer(o.Reviewer)) {
		// pending is a person taking a model's rejection back for review
		return fmt.Errorf("invalid account outcome status %q", o.Status)
	}
	if o.At.IsZero() {
		o.At = time.Now().UTC()
	}
	return j.append("account_outcome", o)
}

// accountRecords returns the account proposals in the journal, the latest
// status of each (proposed, applied, rejected or retracted) and the latest
// decision on each.
func (j *Journal) accountRecords() (map[string]AccountProposal, map[string]string, map[string]AccountOutcome,
	error) {
	proposals := map[string]AccountProposal{}
	status := map[string]string{}
	outcomes := map[string]AccountOutcome{}
	hist, err := j.History()
	if errors.Is(err, os.ErrNotExist) {
		return proposals, status, outcomes, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}

	for _, raw := range hist {
		var head struct {
			Kind string          `json:"kind"`
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(raw, &head) != nil {
			continue
		}
		switch head.Kind {
		case "account_proposal":
			var p AccountProposal
			if json.Unmarshal(head.Data, &p) == nil && p.ID != "" {
				proposals[p.ID] = p
				status[p.ID] = ProposalPending
			}
		case "account_outcome":
			var o AccountOutcome
			if json.Unmarshal(head.Data, &o) == nil && o.ProposalID != "" {
				status[o.ProposalID] = o.Status
				outcomes[o.ProposalID] = o
			}
		}
	}

	// pending proposals reach the owner merges moved them to
	r := readRedirects(hist)
	var items []pendingItem
	for id, p := range proposals {
		if status[id] != ProposalPending {
			continue
		}
		moved := r.redirected(&p.OwnerID)
		proposals[id] = p
		items = append(items, pendingItem{id: id, key: p.OwnerID + "|" + p.Platform + "|" + strings.ToLower(p.Handle),
			created: p.CreatedAt, moved: moved})
	}
	markSuperseded(items, func(id, _ string, _ time.Time) { status[id] = ProposalSuperseded })
	return proposals, status, outcomes, nil
}

// AccountEntry is an account proposal with its status and latest decision.
type AccountEntry struct {
	Proposal AccountProposal `json:"proposal"`
	Status   string          `json:"status"`
	Outcome  *AccountOutcome `json:"outcome,omitempty"`
}

// AccountEntries returns every account proposal in the journal, oldest
// first, with its status and latest decision.
func (j *Journal) AccountEntries() ([]AccountEntry, error) {
	proposals, status, outcomes, err := j.accountRecords()
	if err != nil {
		return nil, err
	}
	out := make([]AccountEntry, 0, len(proposals))
	for id, p := range proposals {
		e := AccountEntry{Proposal: p, Status: status[id]}
		if o, ok := outcomes[id]; ok {
			e.Outcome = &o
		}
		out = append(out, e)
	}
	sort.Slice(out, func(a, b int) bool {
		if !out[a].Proposal.CreatedAt.Equal(out[b].Proposal.CreatedAt) {
			return out[a].Proposal.CreatedAt.Before(out[b].Proposal.CreatedAt)
		}
		return out[a].Proposal.ID < out[b].Proposal.ID
	})
	return out, nil
}

// FormatAccountEntries describes account proposals for a reviewer.
func FormatAccountEntries(entries []AccountEntry) string {
	if len(entries) == 0 {
		return "No account proposals in the journal.\n"
	}

	var b strings.Builder
	for i, e := range entries {
		if i > 0 {
			b.WriteString("\n")
		}
		p := e.Proposal
		fmt.Fprintf(&b, "%s  %s\n", p.ID, strings.ToUpper(e.Status))
		if p.AccountID != "" {
			fmt.Fprintf(&b, "  %s [%s]: the %s profile %q (%s) shares one of its handles; approving links it "+
				"as the organization's\n", p.Owner, p.OwnerID, p.Platform, p.Handle, p.EvidenceURL)
		} else {
			fmt.Fprintf(&b, "  %s [%s]: record the %s account %q, from %s\n", p.Owner, p.OwnerID, p.Platform,
				p.Handle, p.EvidenceURL)
		}
		if p.Advice != "" {
			fmt.Fprintf(&b, "  - judged %s\n", p.Advice)
		}
		if o := e.Outcome; o != nil {
			fmt.Fprintf(&b, "  %s by %s at %s\n", o.Status, o.Reviewer, o.At.Format(time.RFC3339))
		}
	}
	return b.String()
}

// PendingAccount returns an account proposal that is recorded and no person
// has decided: still awaiting a decision, or rejected by a model or
// classifier on its own.
func (j *Journal) PendingAccount(id string) (AccountProposal, error) {
	proposals, status, outcomes, err := j.accountRecords()
	if err != nil {
		return AccountProposal{}, err
	}
	p, ok := proposals[id]
	if !ok {
		return AccountProposal{}, fmt.Errorf("no account proposal %s", id)
	}
	if !PersonDecidable(status[id], outcomes[id].Reviewer) {
		return AccountProposal{}, fmt.Errorf("account proposal %s is already %s", id, status[id])
	}
	return p, nil
}

// AccountDecision returns an account proposal's latest status and who left
// it so, or "" for both when it is not in the journal.
func (j *Journal) AccountDecision(id string) (status, reviewer string, err error) {
	_, st, outcomes, err := j.accountRecords()
	if err != nil {
		return "", "", err
	}
	return st[id], outcomes[id].Reviewer, nil
}

// AppliedAccount returns an applied account proposal and the decision that
// applied it, with the edge and properties it created.
func (j *Journal) AppliedAccount(id string) (AccountProposal, AccountOutcome, error) {
	proposals, status, outcomes, err := j.accountRecords()
	if err != nil {
		return AccountProposal{}, AccountOutcome{}, err
	}
	p, ok := proposals[id]
	if !ok || status[id] != ProposalApplied {
		return AccountProposal{}, AccountOutcome{}, fmt.Errorf("account proposal %s is not applied", id)
	}
	return p, outcomes[id], nil
}

// AccountApplier writes the assets and relationships an accepted account
// proposal records.
type AccountApplier interface {
	FindEntityById(ctx context.Context, id string) (*dbt.Entity, error)
	CreateAsset(ctx context.Context, a oam.Asset) (*dbt.Entity, error)
	CreateEdge(ctx context.Context, e *dbt.Edge) (*dbt.Edge, error)
	CreateEntityProperty(ctx context.Context, e *dbt.Entity, p oam.Property) (*dbt.EntityTag, error)
	CreateEdgeProperty(ctx context.Context, e *dbt.Edge, p oam.Property) (*dbt.EdgeTag, error)
}

// AccountDeleter removes the edge and properties an applied account proposal
// created.
type AccountDeleter interface {
	DeleteEdge(ctx context.Context, id string) error
	DeleteEntityTag(ctx context.Context, id string) error
}

// accountUniqueID is the stable key of a platform account, so the same
// account is one asset however many times it is recorded.
func accountUniqueID(p AccountProposal) string {
	return strings.ToLower(p.Platform) + ":" + strings.ToLower(p.Handle)
}

// ApplyAccount records an accepted account proposal as an Account asset the
// owning organization controls: Account plus an Organization -> account ->
// Account relationship, both tagged amass-ai. A lead's stored Account is
// used, and marked verified by review. It returns the decision's record of
// what it created: the relationship's edge and the properties it added.
func ApplyAccount(ctx context.Context, w AccountApplier, p AccountProposal) (AccountOutcome, error) {
	var o AccountOutcome
	if p.OwnerID == "" || p.Handle == "" {
		return o, errors.New("account proposal needs an owner and handle")
	}
	org, err := w.FindEntityById(ctx, p.OwnerID)
	if err != nil || org == nil {
		return o, fmt.Errorf("owner %s not found: %w", p.OwnerID, err)
	}

	var acct *dbt.Entity
	if p.AccountID != "" {
		acct, err = w.FindEntityById(ctx, p.AccountID)
		if err != nil || acct == nil {
			return o, fmt.Errorf("account %s not found: %w", p.AccountID, err)
		}
		// the review's own tags, so a retraction leaves a collector's
		// verified=true where one was recorded
		for name, value := range map[string]string{"verified": "true", "verified_by": "review"} {
			if tag, err := w.CreateEntityProperty(ctx, acct, &oamgen.SimpleProperty{PropertyName: name,
				PropertyValue: value, DataSource: InferenceSource}); err == nil && tag != nil {
				o.TagIDs = append(o.TagIDs, tag.ID)
			}
		}
	} else {
		acct, err = w.CreateAsset(ctx, &oamacct.Account{ID: accountUniqueID(p), Type: p.AccountType,
			Username: p.Handle})
		if err != nil || acct == nil {
			return o, fmt.Errorf("create account %s: %w", accountUniqueID(p), err)
		}
	}
	if _, err := w.CreateEntityProperty(ctx, acct, &oamgen.SourceProperty{DataSource: InferenceSource,
		Confidence: p.Confidence}); err != nil {
		return o, fmt.Errorf("record the source of account %s: %w", accountUniqueID(p), err)
	}

	edge, err := w.CreateEdge(ctx, &dbt.Edge{
		Relation:   &oamgen.SimpleRelation{Name: "account"},
		FromEntity: org,
		ToEntity:   acct,
	})
	if err != nil || edge == nil {
		return o, fmt.Errorf("link %s to account: %w", p.Owner, err)
	}
	if _, err := w.CreateEdgeProperty(ctx, edge, &oamgen.SourceProperty{DataSource: InferenceSource,
		Confidence: p.Confidence}); err != nil {
		// without its source the relation would read as collected evidence
		return o, errors.Join(fmt.Errorf("record the source of %s's account relation: %w", p.Owner, err),
			undoEdge(ctx, w, edge.ID))
	}

	o.EdgeID = edge.ID
	return o, nil
}
