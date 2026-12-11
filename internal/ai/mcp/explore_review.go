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

	"github.com/owasp-amass/amass/v5/internal/graph"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/review"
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

// reviewAccess says whether a link may decide proposals, and why not.
type reviewAccess struct {
	CanDecide bool   `json:"can_decide"`
	Reason    string `json:"reason,omitempty"`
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
}

func (d exploreDecision) check() error {
	switch {
	case d.ID == "":
		return errors.New("a proposal ID is required")
	case d.Decision != lenscli.DecisionApprove && d.Decision != lenscli.DecisionReject:
		return errors.New("the explorer approves or rejects a proposal; retract it with amass review")
	case review.IsNameKindProposal(d.ID) && d.Decision == lenscli.DecisionApprove &&
		d.As != review.NameKindPerson && d.As != review.NameKindOrganization:
		return errors.New("approving a name proposal needs whether the name is a person or an organization")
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
	j := v.Journal
	if v.Operator != nil && v.Operator.Journal != nil {
		j = v.Operator.Journal
	}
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
	if review.IsNameKindProposal(d.ID) && !d.Only {
		target += ", and every pending proposal of the same name in the same field"
	}
	out := decisionConfirm{ID: d.ID, Decision: d.Decision, Writes: d.Decision == lenscli.DecisionApprove}
	if out.Writes {
		out.Message = fmt.Sprintf("Approve proposal %s? This changes the Asset Database.", target)
	} else {
		out.Message = fmt.Sprintf("Reject proposal %s? This records your decision; the Asset Database is not "+
			"changed.", target)
	}
	out.Message += reviewDetail(ctx, j, v.Runner.Graph, d.ID, d.Decision, d.Only, d.As)
	return out, nil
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
// posted as JSON: {"decisions": [{"id", "decision", "as", "name", "only"}]}.
// Each is decided as review_proposal decides it, and one that fails does not
// stop the others.
func (v *VizLinks) serveDecide(w http.ResponseWriter, r *http.Request, l vizLink) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	if r.Method != http.MethodPost {
		writeExploreError(w, http.StatusMethodNotAllowed, errors.New("a decision is posted"))
		return
	}
	// a form another page posts cannot carry JSON without the browser
	// asking this server first, which it never allows
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		writeExploreError(w, http.StatusUnsupportedMediaType, errors.New("a decision is posted as JSON"))
		return
	}
	if access := v.reviewAccess(l); !access.CanDecide {
		writeExploreError(w, http.StatusForbidden, errors.New(access.Reason))
		return
	}

	var req struct {
		Decisions []exploreDecision `json:"decisions"`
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

	op := v.Operator
	// the decisions outlive a closed page, as an approval page's do
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), decideTimeout)
	defer cancel()
	// what each pending proposal is about, to tell the explorer what the
	// decisions changed (a decision can decide others: a name's proposals)
	before := map[string][]string{}
	if recs, err := lenscli.PendingRecords(op.Journal, nil); err == nil {
		for _, rec := range recs {
			before[rec.ID] = rec.Entities
		}
	}
	results := make([]decisionResult, 0, len(req.Decisions))
	for _, d := range req.Decisions {
		res := decisionResult{ID: d.ID, Decision: d.Decision}
		err := d.check()
		if err == nil {
			err = personNameProblem(op.Journal, d.ID, d.Decision, d.As, d.Name)
		}
		if err == nil {
			res.Text, err = lenscli.DecideNamed(ctx, op.Graph, op.Journal, d.Decision, d.ID, d.As, d.Name,
				exploreReviewer, d.Only)
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
			res.Text = strings.TrimSpace(res.Text)
		}
		results = append(results, res)
	}
	_ = json.NewEncoder(w).Encode(decideAnswer{Results: results, Decided: decided(op.Journal, before),
		Changed: []string{}, Gone: []string{}}.affected(ctx, v.Runner.Graph, before))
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
