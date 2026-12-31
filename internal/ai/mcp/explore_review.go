// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// The explorer decides proposals for a user who opened it from the
// operator's connection: it shows the same question an approval page shows,
// and the user's click on its Confirm button is the approval, as a click on
// the approval page is. A link drawn for a read-only connection never
// decides anything.

const (
	// maxExploreDecisions bounds the proposals one confirmation decides.
	maxExploreDecisions = 100
	maxDecideBytes      = 1 << 20
	// exploreReviewer is recorded as who decided, a person, through the
	// explorer.
	exploreReviewer = "mcp:explorer (confirmed in the explorer)"
	decideTimeout   = 5 * time.Minute
)

// reviewAccess says whether a link may decide proposals, and why not, with
// how far the name-kind classifier is.
type reviewAccess struct {
	CanDecide bool   `json:"can_decide"`
	Reason    string `json:"reason,omitempty"`
	// Names is the name-kind classifier's status, and whether it may decide
	// the pending name proposals it is sure of (Applies).
	Names *namesStatus `json:"names,omitempty"`
	// CanLookUp is whether the link may ask the engine for an owner lookup
	// (serveLookup), and LookUpReason why not.
	CanLookUp    bool   `json:"can_look_up"`
	LookUpReason string `json:"look_up_reason,omitempty"`
}

type namesStatus struct {
	ai.NameKindStatus
	Applies bool `json:"applies"`
}

// reviewStatus is reviewAccess with the classifier's status.
func (v *VizLinks) reviewStatus(l vizLink) reviewAccess {
	out := v.reviewAccess(l)
	out.CanLookUp, out.LookUpReason = v.lookupAccess(l)
	j := v.reviewJournal()
	if j == nil {
		return out
	}
	if st, err := ai.NameKindTrainingStatus(j); err == nil {
		out.Names = &namesStatus{NameKindStatus: st, Applies: v.Operator != nil && v.Operator.ClassifierApplies}
	}
	return out
}

// reviewJournal is the journal the proposals are read from and decided in.
func (v *VizLinks) reviewJournal() *review.Journal {
	if v.Operator != nil && v.Operator.Journal != nil {
		return v.Operator.Journal
	}
	return v.Journal
}

func (v *VizLinks) reviewAccess(l vizLink) reviewAccess {
	switch {
	case !l.review:
		return reviewAccess{Reason: "This explorer was opened through a read-only connection, which cannot " +
			"decide proposals. Ask for it through the operator's connection, or decide with amass review."}
	case v.Operator == nil:
		return reviewAccess{Reason: "The server is not in operator mode, so proposals cannot be decided here."}
	case v.Operator.Journal == nil:
		return reviewAccess{Reason: "No review journal is configured."}
	case v.Operator.Graph.Repo == nil:
		return reviewAccess{Reason: "No Asset Database is open."}
	}
	return reviewAccess{CanDecide: true}
}

// exploreDecision is one decision the user confirmed: approve or reject,
// with what a name proposal (as, name) or a merge (only) also needs.
type exploreDecision struct {
	ID       string `json:"id"`
	Decision string `json:"decision"`
	As       string `json:"as,omitempty"`
	Name     string `json:"name,omitempty"`
	Only     bool   `json:"only,omitempty"`
	// Under is the organization a unit is a part of, when it is not the one
	// proposed (lenscli.ParentChoice).
	Under string `json:"under,omitempty"`
}

func (d exploreDecision) check() error {
	switch {
	case d.ID == "":
		return errors.New("a proposal ID is required")
	case d.Decision != lenscli.DecisionApprove && d.Decision != lenscli.DecisionReject &&
		d.Decision != lenscli.DecisionRetract:
		return errors.New("a proposal is approved, rejected or retracted")
	case review.IsNameKindProposal(d.ID) && d.Decision == lenscli.DecisionApprove &&
		d.As != review.NameKindPerson && d.As != review.NameKindOrganization:
		return errors.New("approving a name proposal needs whether the name is a person or an organization")
	case strings.HasPrefix(d.ID, review.OrgPairPrefix) && (d.As == "" || d.Decision != lenscli.DecisionApprove):
		return errors.New("say how the two organizations relate")
	}
	return nil
}

// decisionConfirm is what the user is asked before a decision: the same
// question the approval page asks.
type decisionConfirm struct {
	ID       string `json:"id"`
	Decision string `json:"decision"`
	Message  string `json:"message"`
	// Writes is set when the decision changes the Asset Database.
	Writes bool `json:"writes"`
}

// confirmDecision is the question for one decision.
func (v *VizLinks) confirmDecision(ctx context.Context, d exploreDecision) (decisionConfirm, error) {
	if err := d.check(); err != nil {
		return decisionConfirm{}, err
	}
	j := v.reviewJournal()
	if j == nil {
		return decisionConfirm{}, errors.New("no review journal is configured")
	}
	if err := personNameProblem(j, d.ID, d.Decision, d.As, d.Name); err != nil {
		return decisionConfirm{}, err
	}

	target := d.ID
	if d.As != "" {
		target += " as " + d.As
	}
	if d.Name != "" {
		target += fmt.Sprintf(" named %q", d.Name)
	}
	if d.Under != "" {
		target += " under " + v.parentName(ctx, d.Under)
	}
	if review.IsNameKindProposal(d.ID) && !d.Only {
		target += ", and every pending proposal of the same name in the same field"
	}
	out := decisionConfirm{ID: d.ID, Decision: d.Decision, Writes: d.Decision != lenscli.DecisionReject}
	switch d.Decision {
	case lenscli.DecisionApprove:
		out.Message = fmt.Sprintf("Approve proposal %s? This changes the Asset Database.", target)
	case lenscli.DecisionRetract:
		out.Message = fmt.Sprintf("Take back proposal %s? This changes the Asset Database.", target)
	default:
		out.Message = fmt.Sprintf("Reject proposal %s? This records your decision; the Asset Database is not "+
			"changed.", target)
	}
	out.Message += reviewDetail(ctx, j, v.Runner.Graph, d.ID, d.Decision, d.Only, d.As)
	return out, nil
}

// parentName is what a chosen parent is called: a stored one's name, or
// the name given for one to record.
func (v *VizLinks) parentName(ctx context.Context, under string) string {
	if a, err := v.Runner.Graph.GetAsset(ctx, under); err == nil {
		return graph.AssetLabel(a)
	}
	return strings.TrimPrefix(under, lenscli.NewParent)
}

// decisionResult is what became of one decision.
type decisionResult struct {
	ID       string `json:"id"`
	Decision string `json:"decision"`
	OK       bool   `json:"ok"`
	Text     string `json:"text,omitempty"`
	Error    string `json:"error,omitempty"`
}

// serveDecide carries out the decisions the user confirmed in the explorer,
// posted as JSON: {"decisions": [{"id", "decision", "as", "name", "only"}],
// "reviewer": "the name the user gave themselves"}.
// Each is decided as review_proposal decides it, and one that fails does not
// stop the others.
func (v *VizLinks) serveDecide(w http.ResponseWriter, r *http.Request, l vizLink) {
	if !v.operatorPost(w, r, l) {
		return
	}

	var req struct {
		Decisions []exploreDecision `json:"decisions"`
		Reviewer  string            `json:"reviewer"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDecideBytes)).Decode(&req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the decisions could not be read: %w", err))
		return
	}
	switch {
	case len(req.Decisions) == 0:
		writeExploreError(w, http.StatusBadRequest, errors.New("no decision was posted"))
		return
	case len(req.Decisions) > maxExploreDecisions:
		writeExploreError(w, http.StatusBadRequest,
			fmt.Errorf("at most %d proposals are decided at once", maxExploreDecisions))
		return
	}

	reviewer := exploreReviewer
	if name := personAtPage(req.Reviewer); name != "" {
		reviewer = fmt.Sprintf("mcp:%s:%s (%s)", webClient, name, webVia)
	}

	op := v.Operator
	// the decisions outlive a closed page, as an approval page's do
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), decideTimeout)
	defer cancel()
	// what each pending proposal is about, to tell the explorer what the
	// decisions changed (a decision can decide others: a name's proposals)
	before := pendingEntities(op.Journal)
	results := make([]decisionResult, 0, len(req.Decisions))
	for _, d := range req.Decisions {
		res := decisionResult{ID: d.ID, Decision: d.Decision}
		err := d.check()
		if err == nil {
			err = personNameProblem(op.Journal, d.ID, d.Decision, d.As, d.Name)
		}
		if err == nil {
			res.Text, err = lenscli.Decide(ctx, op.Graph, op.Journal, lenscli.Choice{Decision: d.Decision, ID: d.ID,
				As: d.As, WrittenAs: d.Name, Under: d.Under, Reviewer: reviewer, Only: d.Only})
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
			res.Text = strings.TrimSpace(res.Text)
			// a person's own question waits in no listing
			if q, err := review.OrgPair(d.ID); err == nil && strings.HasPrefix(d.ID, review.OrgPairPrefix) {
				before[d.ID] = []string{q.SubjectID, q.OtherID}
			}
		}
		results = append(results, res)
	}
	_ = json.NewEncoder(w).Encode(decideAnswer{Results: results, Decided: decided(op.Journal, before),
		Changed: []string{}, Gone: []string{}}.affected(ctx, v.Runner.Graph, before))
}

// operatorPost answers what is not a decision the link may post: anything
// but a JSON POST, or a link that may not decide. It reports whether the
// request may go on.
func (v *VizLinks) operatorPost(w http.ResponseWriter, r *http.Request, l vizLink) bool {
	if !jsonPost(w, r) {
		return false
	}
	if access := v.reviewAccess(l); !access.CanDecide {
		writeExploreError(w, http.StatusForbidden, errors.New(access.Reason))
		return false
	}
	return true
}

// jsonPost answers anything but a JSON POST, and reports whether the request
// is one.
func jsonPost(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	if r.Method != http.MethodPost {
		writeExploreError(w, http.StatusMethodNotAllowed, errors.New("this request is posted"))
		return false
	}
	// a form another page posts cannot carry JSON without the browser
	// asking this server first, which it never allows
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		writeExploreError(w, http.StatusUnsupportedMediaType, errors.New("this request is posted as JSON"))
		return false
	}
	return true
}

// serveTrain trains the name-kind classifier on the decisions on hand, as
// amass ai train -kind name_kind does, and keeps it where the engine and the
// review read it from.
func (v *VizLinks) serveTrain(w http.ResponseWriter, r *http.Request, l vizLink) {
	if !v.operatorPost(w, r, l) {
		return
	}
	m, metrics, err := ai.TrainNameKind(v.Operator.Journal, v.now())
	if err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the name classifier was not trained: %w", err))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"model": m.ModelID,
		"text": fmt.Sprintf("Trained %s from %d of your decisions (%d held out to check it): precision %.2f, "+
			"recall %.2f. It decides %s.", m.ModelID, metrics.TrainingExamples+metrics.HoldoutExamples,
			metrics.HoldoutExamples, metrics.HoldoutPotentialPrecision, metrics.HoldoutPotentialRecall,
			ai.NameKindKind.Thresholds(m))})
}

// serveClassifyNames has the trained name-kind classifier decide the
// pending name proposals it is sure of, when the configuration lets it
// (classifier_applies) and the user confirmed it in the explorer. Each is
// recorded as the classifier's decision, never a training label, and can
// be retracted.
func (v *VizLinks) serveClassifyNames(w http.ResponseWriter, r *http.Request, l vizLink) {
	if !v.operatorPost(w, r, l) {
		return
	}
	op := v.Operator
	if !op.ClassifierApplies {
		writeExploreError(w, http.StatusForbidden, errors.New("the classifier only advises: set "+
			"options.ai.classifier_applies (or AMASS_AI_CLASSIFIER_APPLIES) to let it decide"))
		return
	}
	answers, err := ai.NameKindPendingAnswers(op.Journal)
	if err != nil {
		writeExploreError(w, http.StatusBadRequest, err)
		return
	}
	ids := make([]string, 0, len(answers))
	for id := range answers {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), decideTimeout)
	defer cancel()
	before := pendingEntities(op.Journal)
	results := make([]decisionResult, 0, len(ids))
	for _, id := range ids {
		a := answers[id]
		res := decisionResult{ID: id, Decision: lenscli.DecisionApprove}
		text, err := lenscli.Decide(ctx, op.Graph, op.Journal, lenscli.Choice{Decision: lenscli.DecisionApprove, ID: id,
			As: a.Kind, Reviewer: review.ClassifierReviewer(a.Model), Only: true})
		if err != nil {
			res.Error = a.Name + ": " + err.Error()
		} else {
			res.OK = true
			res.Text = fmt.Sprintf("%s: %s (%d). %s", a.Name, a.Kind, a.Confidence, strings.TrimSpace(text))
		}
		results = append(results, res)
	}
	_ = json.NewEncoder(w).Encode(decideAnswer{Results: results, Decided: decided(op.Journal, before),
		Changed: []string{}, Gone: []string{}}.affected(ctx, v.Runner.Graph, before))
}

// pendingEntities is what each pending proposal is about, by ID.
func pendingEntities(j *review.Journal) map[string][]string {
	out := map[string][]string{}
	if recs, err := lenscli.PendingRecords(j, nil); err == nil {
		for _, rec := range recs {
			out[rec.ID] = rec.Entities
		}
	}
	return out
}

// decideAnswer is what the decisions did: each one's result, every proposal
// they decided, and the assets those were about, still stored (Changed) or
// no longer (Gone, such as the record a merge joined into another).
type decideAnswer struct {
	Results []decisionResult `json:"results"`
	Decided []string         `json:"decided"`
	Changed []string         `json:"changed"`
	Gone    []string         `json:"gone"`
}

// decided are the proposals pending before that are no longer.
func decided(j *review.Journal, before map[string][]string) []string {
	still := map[string]bool{}
	recs, err := lenscli.PendingRecords(j, nil)
	if err != nil {
		return []string{}
	}
	for _, rec := range recs {
		still[rec.ID] = true
	}
	out := []string{}
	for id := range before {
		if !still[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func (a decideAnswer) affected(ctx context.Context, g graph.Graph, before map[string][]string) decideAnswer {
	exists := entityExists(ctx, g)
	seen := map[string]bool{}
	for _, id := range a.Decided {
		for _, e := range before[id] {
			if seen[e] {
				continue
			}
			seen[e] = true
			if exists == nil || exists(e) {
				a.Changed = append(a.Changed, e)
			} else {
				a.Gone = append(a.Gone, e)
			}
		}
	}
	return a
}
