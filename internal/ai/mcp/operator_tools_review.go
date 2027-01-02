// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// reviewTools are the tools that list, watch and decide review proposals.
func (t *operatorTools) reviewTools() {
	op, runner := t.op, t.runner
	// declining to approve a proposal rejects it
	op.addDecliner(ToolReviewProposal, op.declineReview)

	t.add(ToolListProposals, "List proposals",
		"The proposals awaiting review (ownership, merges, identity corrections, names, contributions) with ID, "+
			"evidence and status. pending: only those awaiting a decision, most pressing first. id: one in full, as "+
			"the user sees it; show that before asking them to decide.",
		obj(nil, map[string]any{
			"pending": map[string]any{"type": "boolean",
				"description": "List only proposals that are still awaiting a decision, the most pressing first."},
			"applied": map[string]any{"type": "boolean",
				"description": "List instead the changes the AI applied, and the proposals it rejected, automatically."},
			"links": map[string]any{"type": "boolean",
				"description": "List instead what became of the approval links given in the last week: approved " +
					"(and whether it worked), declined, still awaiting or expired unused."},
			"id": map[string]any{"type": "string",
				"description": "Show this one proposal in full, with what the database holds about its assets."},
			"target": map[string]any{"type": "string",
				"description": "With pending or applied: only those from the enumerations of this domain, " +
					"address, range or AS number."},
			"run_id": map[string]any{"type": "string", "description": "With pending or applied: only those from this run."},
			"offset": map[string]any{"type": "integer", "minimum": 0,
				"description": "With pending or applied: how many to skip, to see the next ones."},
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxProposalsShown,
				"description": fmt.Sprintf("With pending or applied: how many to show (default %d).", proposalsShown)},
			"lead": map[string]any{"type": "string",
				"description": "Show one document lead (doclead:<run>:<entity>, as applied lists them) instead: " +
					"its document, how it settled and, when confirmed, each asset it led to."},
		}), readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			if op.Journal == nil {
				return nil, errors.New("no review journal is configured")
			}

			var a struct {
				Pending bool   `json:"pending"`
				Applied bool   `json:"applied"`
				Lead    string `json:"lead"`
				Links   bool   `json:"links"`
				ID      string `json:"id"`
				Target  string `json:"target"`
				RunID   string `json:"run_id"`
				Offset  int    `json:"offset"`
				Limit   int    `json:"limit"`
			}
			if len(raw) > 0 {
				if err := graph.DecodeStrict(raw, &a); err != nil {
					return nil, err
				}
			}

			if a.Links {
				if op.Approvals == nil {
					return textResult("This server gives no approval links: its client shows approval " +
						"dialogs, or it has no public URL."), nil
				}
				return textResult(OutcomesText(op.Approvals.Outcomes())), nil
			}
			if a.ID != "" {
				d, err := lenscli.ProposalDetailText(op.Journal, a.ID, assetContext(ctx, runner.Graph))
				if err != nil {
					return nil, err
				}
				text := d.Text
				if d.Status == review.ProposalPending {
					approve, decline := lenscli.ApprovalEffect(d.Kind, false, "")
					text += "\n" + approve + "\n" + decline + "\n"
				}
				return textResult(text), nil
			}
			if a.Lead != "" {
				if runner.Graph == nil {
					return nil, errors.New("no asset database is open")
				}
				text, err := lenscli.LeadFootprintText(op.Journal, a.Lead, func(id string) (graph.Asset, bool) {
					asset, err := runner.Graph.GetAsset(ctx, id)
					return asset, err == nil
				})
				if err != nil {
					return nil, err
				}
				return textResult(text), nil
			}

			var runs []collect.Run
			if op.Collect != nil {
				runs = op.Collect.AllRuns()
			}
			page, err := proposalPage(runs, a.Target, a.RunID, a.Offset, a.Limit)
			if err != nil {
				return nil, err
			}
			var text string
			switch {
			case a.Applied:
				text, err = lenscli.AppliedProposalsTextLive(op.Journal, entityExists(ctx, runner.Graph), page)
			case a.Pending:
				text, err = lenscli.PendingProposalsTextLive(op.Journal, entityExists(ctx, runner.Graph), page)
				if err == nil {
					text += appliedNote(op.Journal, entityExists(ctx, runner.Graph), page)
				}
			case a.Target != "" || a.RunID != "" || a.Offset != 0 || a.Limit != 0:
				return nil, errors.New("target, run_id, offset and limit go with pending or applied")
			default:
				text, err = lenscli.ProposalsText(op.Journal)
			}
			if err != nil {
				return nil, err
			}
			if masked := review.MaskContacts(text); masked != text {
				text = masked + "\nEmail addresses and phone numbers are masked in this list; id shows one " +
					"proposal with them.\n"
			}

			return textResult(text), nil
		})

	t.add(ToolWatchDecisions, "Wait for proposals",
		"Wait for new review items while an enumeration runs: proposals awaiting the user, and what the AI "+
			"applied or rejected on its own; it returns at once when a run ends (runs_ended). Call first without "+
			"cursor, then with the cursor returned. Reads only.",
		obj(nil, map[string]any{
			"cursor": map[string]any{"type": "string",
				"description": "The cursor a previous call returned; omit to start from now."},
			"wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxDecisionWait,
				"description": fmt.Sprintf("How long to wait for new items (default %d, at most %d).",
					defaultDecisionWait, maxDecisionWait)},
		}), readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			if op.Journal == nil {
				return nil, errors.New("no review journal is configured")
			}
			if !op.AnnounceDecisions {
				return textResult("Decision announcements are turned off (attribution is off, or " +
					"AMASS_AI_ANNOUNCE_DECISIONS is false). list_proposals still lists proposals and applied " +
					"changes on request."), nil
			}

			var a struct {
				Cursor string `json:"cursor"`
				Wait   *int   `json:"wait_seconds"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &a); err != nil {
					return nil, err
				}
			}

			wait := defaultDecisionWait
			if a.Wait != nil {
				wait = min(max(*a.Wait, 0), maxDecisionWait)
			}

			return watchDecisions(ctx, op.Journal, a.Cursor, time.Duration(wait)*time.Second,
				entityExists(ctx, runner.Graph), op.endedRuns())
		})

	t.add(ToolReviewProposal, "Review a proposal",
		"Approve, reject or retract a proposal by ID; approving and retracting change the database, after the "+
			"user approves. as answers a name (nk-) as person or organization, and how two organizations relate: ask "+
			"the user which. pair-<id>-<id> asks that about any two. Deciding one decides its same-name and "+
			"same-institution ones unless only is true. A contribution (ctb-) can only be retracted.",
		obj([]string{"proposal_id", "decision"}, map[string]any{
			"proposal_id": map[string]any{"type": "string"},
			"decision": map[string]any{"type": "string",
				"enum": []string{lenscli.DecisionApprove, lenscli.DecisionReject, lenscli.DecisionRetract}},
			"as": map[string]any{"type": "string", "enum": answerNames(),
				"description": "What a name is, or how the first organization relates to the second: the same, a part " +
					"or a subsidiary of it, the parent of it (has_), or an affiliate it does not control. Reject " +
					"when they are unrelated"},
			"only": map[string]any{"type": "boolean",
				"description": "Decide just this name proposal, not the others of the same name; or approve just " +
					"this merge, not the institution's other pending merges"},
			"under": map[string]any{"type": "string", "maxLength": 200,
				"description": "The right organization, when not the one proposed: for a unit, or for how two relate (then " +
					"as says how the first relates to it). Its name or ID, or new:NAME to record a unit's. Approving an applied unit proposal with it moves the unit"},
			"name": map[string]any{"type": "string", "maxLength": 200,
				"description": "With as person: how the person's name is written, as the user gave it"},
		}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(false)},
		func(ctx context.Context, req *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				ProposalID string `json:"proposal_id"`
				Decision   string
				As         string
				Name       string
				Under      string
				Only       bool
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return nil, err
			}
			if op.Journal == nil {
				return nil, errors.New("no review journal is configured")
			}

			decide := func(via string) (*mcp.CallToolResult, error) {
				dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
				defer cancel()
				text, err := lenscli.Decide(dctx, op.Graph, op.Journal, lenscli.Choice{Decision: a.Decision,
					ID: a.ProposalID, As: a.As, WrittenAs: a.Name, Under: a.Under, Reviewer: approver(req, via), Only: a.Only})
				if err != nil {
					return nil, err
				}

				return textResult(text), nil
			}
			if a.Decision == lenscli.DecisionReject || a.Decision == "" {
				return decide("no write")
			}

			// A name that cannot be written as a person's fails only after the
			// user approves; say so now, before asking them.
			if err := personNameProblem(op.Journal, a.ProposalID, a.Decision, a.As, a.Name); err != nil {
				return nil, err
			}

			target := a.ProposalID
			if a.As != "" {
				target += " as " + a.As
			}
			if a.Name != "" {
				target += fmt.Sprintf(" named %q", a.Name)
			}
			if a.Under != "" {
				target += fmt.Sprintf(" under %q", a.Under)
			}
			if review.IsNameKindProposal(a.ProposalID) && a.Decision == lenscli.DecisionApprove && !a.Only {
				target += ", and every pending proposal of the same name in the same field"
			}
			msg := fmt.Sprintf("%s proposal %s? This changes the Asset Database.",
				strings.ToUpper(a.Decision[:1])+a.Decision[1:], target)
			msg += reviewDetail(ctx, op.Journal, runner.Graph, a.ProposalID, a.Decision, a.Only, a.As)
			return op.gate(req, msg, decide)
		})
}

// answerNames are what as can answer: what a name is, or how two
// organizations relate.
func answerNames() []string {
	out := []string{review.NameKindPerson, review.NameKindOrganization}
	for _, f := range lens.Fits {
		out = append(out, string(f))
	}
	return out
}

// documentTools are the tools that have the document model read documents.
func (t *operatorTools) documentTools() {
	op := t.op

	t.approveAction(ToolReadDocuments, "Read documents",
		"Have the configured document model (options.ai.documents) read a subject's documents and store what "+
			"they state as OAM, each finding checked against the text, after the user approves. Reads up to "+
			"max_documents (default 2) a call; call again while remaining is above zero.",
		obj(nil, map[string]any{
			"domain": map[string]any{"type": "string", "description": "The domain whose documents are read"},
			"organization": map[string]any{"type": "string",
				"description": "Instead of a domain, the exact name of a stored organization"},
			"max_documents": map[string]any{"type": "integer", "minimum": 1, "maximum": maxDocumentsPerCall,
				"description": "Most documents read in this call (default 2)"},
			"dry_run": map[string]any{"type": "boolean",
				"description": "Read and validate without storing anything"},
			"reread": map[string]any{"type": "boolean",
				"description": "Read documents again even when their version was read, undoing the earlier findings"},
		}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(true)},
		func(ctx context.Context, req *mcp.CallToolRequest, raw json.RawMessage) (string,
			func(via string) (*mcp.CallToolResult, error), error) {
			var a struct {
				Domain       string
				Organization string
				MaxDocuments int  `json:"max_documents"`
				DryRun       bool `json:"dry_run"`
				Reread       bool
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", nil, err
			}

			model, modelID, timeout, err := ai.DocumentModel(op.Documents)
			if err != nil {
				return "", nil, err
			}
			if op.Graph.Repo == nil {
				return "", nil, errors.New("no Asset Database is open")
			}
			// the document model's findings are read as stored; this graph is
			// never handed to the client
			dg := op.Graph
			dg.WithholdDocumentText = false
			root, err := ai.DocumentRoot(ctx, dg, a.Domain, a.Organization)
			if err != nil {
				return "", nil, err
			}
			limit := a.MaxDocuments
			if limit <= 0 {
				limit = defaultDocumentsPerCall
			}
			limit = min(limit, maxDocumentsPerCall)

			action := "store the statements it finds on them as amass-ai observations"
			if a.DryRun {
				action = "check the statements it finds without storing them"
			}
			msg := fmt.Sprintf("Fetch up to %d documents published by %s and send their full text to the document "+
				"model %s, and %s?", limit, graph.AssetLabel(root), modelID, action)
			return msg, func(via string) (*mcp.CallToolResult, error) {
				run, err := ai.ReadDocuments(ctx, dg, op.Graph.Repo, op.Journal, root,
					ai.DocumentRunOptions{Model: model, ModelID: modelID, ModelTimeout: timeout,
						Pages: ai.DocumentPages(op.Documents, model), ChunkChars: op.Documents.ChunkChars,
						Max: limit, Reread: a.Reread, DryRun: a.DryRun, Actor: approver(req, via)})
				if err != nil {
					return nil, err
				}

				result := map[string]any{"run": run}
				if op.ShareDocuments {
					stored := map[string][]review.StoredStatement{}
					for _, d := range run.Documents {
						if len(d.Stored) > 0 {
							stored[d.URL] = d.Stored
						}
					}
					result["statements"] = stored
				}
				if run.Remaining > 0 {
					result["next"] = fmt.Sprintf("%d documents remain; call read_documents again to read them.",
						run.Remaining)
				}
				return jsonResult(result), nil
			}, nil
		})
}

// reviewDetail is what the user is shown, below the question, when asked to
// decide a proposal: the proposal with its evidence, what the database holds
// about its assets, and what approving and declining do. It is empty when
// the proposal cannot be read; the question still names it.
func reviewDetail(ctx context.Context, j *review.Journal, g graph.Graph, id, decision string, only bool,
	as string) string {
	d, _, own, err := lenscli.OrgPairDetail(ctx, g, id, assetContext(ctx, g))
	if !own {
		d, err = lenscli.ProposalDetailText(j, id, assetContext(ctx, g))
	}
	if err != nil {
		return ""
	}

	approve, decline := lenscli.ApprovalEffect(d.Kind, only, as)
	if decision == lenscli.DecisionRetract {
		approve = "Approving undoes what the proposal recorded in the Asset Database."
		decline = "Declining leaves it as it is."
	}
	return "\n\n" + approve + "\n" + decline + "\n\n" + d.Text
}

// personNameProblem is why approving a name proposal as a person would fail
// after the user approved it, said before they are asked: one given name
// alone would join everyone of that name into one person.
func personNameProblem(j *review.Journal, id, decision, as, name string) error {
	if !review.IsNameKindProposal(id) || decision != lenscli.DecisionApprove || as != review.NameKindPerson {
		return nil
	}
	p, err := j.PendingNameKind(id)
	if err != nil {
		return nil
	}
	p.WrittenAs = name
	if err := oamrepo.CheckPersonName(p); err != nil {
		return fmt.Errorf("%w: a person is written with a given and a family name, and one "+
			"given name alone would join everyone of that name into one person. Reject the "+
			"proposal to keep the name on its record, or give how the full name is written (name), "+
			"with the same letters", err)
	}
	return nil
}

// declineReview records the user's no to approving a proposal: the proposal
// is rejected, as review_proposal reject would (a name proposal with the
// others of its name, unless only). Declining a retraction decides nothing.
func (op *Operator) declineReview(ctx context.Context, raw json.RawMessage, reviewer string) (string, error) {
	var a struct {
		ProposalID string `json:"proposal_id"`
		Decision   string
		Only       bool
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if a.Decision != lenscli.DecisionApprove || op.Journal == nil {
		return "", nil
	}

	only := a.Only && review.IsNameKindProposal(a.ProposalID)
	return lenscli.Decide(ctx, op.Graph, op.Journal, lenscli.Choice{Decision: lenscli.DecisionReject, ID: a.ProposalID,
		Reviewer: reviewer, Only: only})
}

// appliedNote tells, below the pending proposals, what the AI decided on
// its own, which needs no decision but the user should hear of, so a list
// of what awaits the user does not read as all there is to review. It counts
// what the page keeps, such as one target's, as the list of applied does.
func appliedNote(j *review.Journal, exists lenscli.EntityExists, page lenscli.ProposalPage) string {
	s, err := lenscli.AppliedByAISummary(j, page.Keep, exists)
	if err != nil || s.Empty() {
		return ""
	}

	rejected := 0
	if s.Rejected != nil {
		rejected = s.Rejected.Total
	}
	return fmt.Sprintf("\nThe AI also decided %d on its own (%d applied, %d rejected), which wait for no "+
		"decision but should be told; list_proposals with applied true lists them, and review_proposal "+
		"can undo one.\n", s.Total+rejected, s.Total, rejected)
}
