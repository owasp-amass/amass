// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/ai/llm"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// Investigation tools let an MCP client, which is itself the model, use the
// answer kinds directly: investigate runs a structured question and returns
// the computed answer with numbered evidence, and verify_citations checks
// the client's prose against that evidence. Every answer kind except paths
// runs without a model on the Amass side.
const (
	ToolInvestigate     = "investigate"
	ToolVerifyCitations = "verify_citations"
	investigateTimeout  = 2 * time.Minute
	investigateMaxItems = 200
	investigateMaxRows  = 200
	// summaryMaxItems is how many evidence items a summary carries.
	summaryMaxItems      = 60
	evidenceStoreEntries = 64
)

// EvidenceStore keeps the evidence of recent investigations so that a
// client can have its prose verified later. It is bounded and in memory.
type EvidenceStore struct {
	mu      sync.Mutex
	bundles map[string]review.EvidenceBundle
	order   []string
}

// NewEvidenceStore returns an empty store.
func NewEvidenceStore() *EvidenceStore {
	return &EvidenceStore{bundles: map[string]review.EvidenceBundle{}}
}

func (s *EvidenceStore) put(b review.EvidenceBundle) (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}

	id := "inv-" + hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()

	s.bundles[id] = b
	s.order = append(s.order, id)
	for len(s.order) > evidenceStoreEntries {
		delete(s.bundles, s.order[0])
		s.order = s.order[1:]
	}

	return id, nil
}

func (s *EvidenceStore) get(id string) (review.EvidenceBundle, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	b, ok := s.bundles[id]
	return b, ok
}

// IsInvestigationTool reports whether name is served by RunInvestigationTool.
func IsInvestigationTool(name string) bool {
	return name == ToolInvestigate || name == ToolVerifyCitations
}

// ToolTimeout is the time a tool call may take.
func ToolTimeout(name string) time.Duration {
	if name == ToolInvestigate {
		return investigateTimeout
	}

	return 25 * time.Second
}

// InvestigationSpecs describes the investigation tools, with enums
// generated from the catalog, the answer kinds and the Open Asset Model.
func InvestigationSpecs(schema graph.SchemaCatalog) []llm.ToolSpec {
	if schema == nil {
		return nil
	}

	var selectors []graph.AssetSearchSchema
	if sc, ok := schema.(graph.AssetSearchCatalog); ok {
		selectors = sc.SearchFields()
	}

	goal := goalJSONSchema(schema.Relations(), selectors).Schema["properties"].(map[string]any)
	kinds := append(answerKindNames(), TraversalRoute)
	hop := llm.ObjectSchema([]string{"direction", "label", "relation_type", "destination_type"}, map[string]any{
		"direction":        map[string]any{"type": "string", "enum": []string{"out", "in"}},
		"label":            llm.StringProp("Exact OAM relation label"),
		"relation_type":    llm.StringProp("Exact OAM relation type, e.g. SimpleRelation"),
		"destination_type": llm.StringProp("OAM asset type reached by the hop"),
	})

	var kindText strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(answerKindCatalog(lens.OwnedTypes(schema), 1)), "\n") {
		kindText.WriteString(line + "\n")
	}

	return []llm.ToolSpec{
		{
			Name: ToolInvestigate,
			Description: "Answer a structured question from the Amass Asset Database and return the computed answer " +
				"with numbered evidence (E1, E2, ...) to cite. Choose answer:\n" + kindText.String() +
				"- route (target_types: the last hop's type): follow exactly the listed hops from the subject.\n" +
				"The paths answer needs a model configured on the Amass side; the others do not.",
			Parameters: llm.ObjectSchema([]string{"subject", "answer"}, map[string]any{
				"subject":      goal["subject"],
				"answer":       map[string]any{"type": "string", "enum": kinds},
				"target_types": goal["target_types"],
				"columns":      goal["columns"],
				"purpose":      goal["purpose"],
				"hops":         map[string]any{"type": "array", "items": hop, "maxItems": 3},
				"max_assets": map[string]any{"type": "integer", "minimum": 1,
					"description": "An optional limit on the assets a lens reads from the footprint, for a quick, " +
						"partial answer; by default it reads the whole footprint, bounded only by time"},
				"owner_steps": map[string]any{"type": "integer", "minimum": 1,
					"description": fmt.Sprintf("How many assets the search for an asset's owner visits before "+
						"giving up (default %d). It stops at the nearest organization, so raise it only when an "+
						"answer reports assets with no owner found", lens.DefaultOwnerSteps)},
				"owner_depth": map[string]any{"type": "integer", "minimum": 1,
					"description": fmt.Sprintf("How many levels the search for the subject's own owner climbs "+
						"(default %d); raise it when the subject's owner is not found", lens.DefaultOwnerDepth)},
				"summary": map[string]any{"type": "boolean",
					"description": "A short answer first: a report's key findings without its sections, the main " +
						"vendors of each kind, and no structured copy of what the answer says (default false)"},
			}),
		},
		{
			Name: ToolVerifyCitations,
			Description: "Check prose against the evidence of an earlier investigate call: every sentence must cite " +
				"evidence items like [E1], every cited item must exist, assets named in a sentence must appear in " +
				"its cited items and be tied to each other by one, and hostnames or IP addresses must come from " +
				"the evidence. not_checked lists sentences naming only the subject, which any item would pass: " +
				"compare those, and every date, count or judgment, with the cited lines.",
			Parameters: llm.ObjectSchema([]string{"text"}, map[string]any{
				"investigation_id": llm.StringProp("The investigation_id returned by investigate"),
				"investigation_ids": map[string]any{"type": "array", "maxItems": maxVerified,
					"items": map[string]any{"type": "string"},
					"description": "Several, for prose that cites more than one: cite an item by its " +
						"investigation's place in this list, [1:E4] or [2:E1]"},
				"text": llm.StringProp("The prose to verify"),
			}),
		},
	}
}

type investigateArgs struct {
	Subject     PlanSubject        `json:"subject"`
	Answer      string             `json:"answer"`
	TargetTypes []string           `json:"target_types"`
	Columns     []lens.TableColumn `json:"columns"`
	Purpose     string             `json:"purpose"`
	Hops        []PlanHop          `json:"hops"`
	MaxAssets   int                `json:"max_assets"`
	OwnerSteps  int                `json:"owner_steps"`
	OwnerDepth  int                `json:"owner_depth"`
	Summary     bool               `json:"summary"`
}

// queryFromArgs builds and validates the Query an investigate call asks
// for.
func queryFromArgs(a investigateArgs, schema graph.SchemaCatalog) (Query, error) {
	var selectors []graph.AssetSearchSchema
	if sc, ok := schema.(graph.AssetSearchCatalog); ok {
		selectors = sc.SearchFields()
	}

	a.Subject = organizationSubject(normalizePlannedSubject(a.Subject, selectors))
	if a.Answer == TraversalRoute {
		if len(a.Hops) == 0 {
			return Query{}, errors.New("a route needs hops")
		}

		return Query{Version: QueryVersion, Subject: a.Subject, Traversal: TraversalRoute,
			TargetTypes: []string{a.Hops[len(a.Hops)-1].DestinationType}, Direction: "both", Purpose: "connected",
			Hops: a.Hops, Source: SourceCaller}, nil
	}
	if len(a.Hops) != 0 {
		return Query{}, errors.New("hops apply only to answer route")
	}

	purpose := a.Purpose
	if purpose == "" {
		purpose = "connected"
	}

	direction := "both"
	if a.Answer == AnswerHierarchy {
		direction = "out"
	}

	goal := InvestigationGoal{Subject: a.Subject, TargetTypes: a.TargetTypes, Direction: direction, Purpose: purpose,
		Answer: a.Answer, Columns: a.Columns}
	if err := validateGoal(goal, schema.Relations(), selectors); err != nil {
		return Query{}, err
	}
	if err := validateAnswer(goal, schema); err != nil {
		return Query{}, err
	}

	q := queryFromPlannedGoal(goal, "", schema)
	q.Source = SourceCaller
	return q, nil
}

// RunInvestigationTool serves investigate and verify_citations. model may
// be nil; the paths answer then fails with advice to choose another kind.

func RunInvestigationTool(ctx context.Context, runner ToolRunner, model llm.Model, store *EvidenceStore, name string, args json.RawMessage) (json.RawMessage, error) {
	if store == nil {
		return nil, errors.New("evidence store not configured")
	}
	switch name {
	case ToolInvestigate:
		var a investigateArgs
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, fmt.Errorf("invalid investigate arguments: %w", err)
		}
		if runner.Catalog == nil {
			return nil, errors.New("OAM catalog not configured")
		}

		q, err := queryFromArgs(a, runner.Catalog)
		if err != nil {
			return nil, err
		}
		if model == nil && !q.Deterministic() {
			return nil, errors.New("the paths answer needs a model configured on the Amass side; without one, " +
				"family or org_group tell how a domain or an organization ties to others, controlled what it " +
				"holds, third_party who it relies on, table a row for each asset, and route follows exact hops")
		}

		if a.MaxAssets > 0 {
			runner.LensLimits.MaxAssets = a.MaxAssets
		}
		if a.OwnerSteps > 0 {
			runner.LensLimits.OwnerSteps = a.OwnerSteps
		}
		if a.OwnerDepth > 0 {
			runner.LensLimits.OwnerDepth = a.OwnerDepth
		}

		inv, err := (Agent{Model: model, Runner: runner}).AskQuery(ctx, q, AdaptiveOptions{})
		if err != nil {
			return nil, err
		}

		maxItems := investigateMaxItems
		if a.Summary {
			maxItems = summaryMaxItems
			inv = summarized(inv)
		}
		bundle := BuildEvidenceBundle(inv, maxItems)
		id, err := store.put(bundle)
		if err != nil {
			return nil, err
		}

		out := investigateResult(id, q, inv, bundle, a.Summary)
		if runner.RunNote != nil {
			if note := runner.RunNote(cmp.Or(q.Subject.Name, q.Subject.Value)); note != "" {
				out["run_note"] = note
			}
		}
		return json.Marshal(out)
	case ToolVerifyCitations:
		var a struct {
			InvestigationID  string   `json:"investigation_id"`
			InvestigationIDs []string `json:"investigation_ids"`
			Text             string   `json:"text"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, fmt.Errorf("invalid verify_citations arguments: %w", err)
		}

		bundle, err := store.cited(a.InvestigationID, a.InvestigationIDs)
		if err != nil {
			return nil, err
		}

		problems := VerifyCitations(a.Text, bundle)
		cited := []string{}
		for _, i := range CitedItems(a.Text, bundle) {
			cited = append(cited, i.Line())
		}

		return json.Marshal(map[string]any{"verified": len(problems) == 0, "problems": problems, "cited": cited,
			"not_checked": NotChecked(a.Text, bundle), "checked": citationsChecked})
	}

	return nil, fmt.Errorf("unknown investigation tool %q", name)
}

// summarized is inv as summary asks for it: the first few vendors of each
// heading instead of them all. The other answers are shortened by leaving
// out their structured copies (investigateResult).
func summarized(inv Investigation) Investigation {
	if r := inv.ThirdPartyReport; r != nil {
		if short, left := r.Shortened(); left != "" {
			inv.ThirdPartyReport = &short
			inv.Answer = thirdPartyText(short) + "\n" + left
		}
	}
	return inv
}

// maxVerified is how many investigations one text may cite.
const maxVerified = 10

// cited returns the evidence of one investigation, or of several in one
// bundle.
func (s *EvidenceStore) cited(id string, ids []string) (review.EvidenceBundle, error) {
	var none review.EvidenceBundle
	if (id == "") == (len(ids) == 0) {
		return none, errors.New("give investigation_id, or investigation_ids for several")
	}
	if len(ids) > maxVerified {
		return none, fmt.Errorf("at most %d investigations can be checked together", maxVerified)
	}
	if id != "" {
		ids = []string{id}
	}
	bundles := make([]review.EvidenceBundle, 0, len(ids))
	for _, i := range ids {
		b, ok := s.get(i)
		if !ok {
			return none, fmt.Errorf("unknown or expired investigation_id %q; run investigate again", i)
		}
		bundles = append(bundles, b)
	}
	if id != "" {
		return bundles[0], nil
	}
	return MergeBundles(bundles), nil
}

// citationsChecked says what verified means, so it is not read as more:
// the citations and the ties between named assets are checked, not that an
// item bears out a date, a count or a judgment the prose states.
const citationsChecked = "every sentence cites existing items, each asset it names is in them, and the assets it " +
	"names together are tied by a cited item; whether an item bears out a date, a count or a judgment in the " +
	"sentence is not checked: read the cited lines for that"

// investigateResult is the client-facing summary of an investigation.
// summary leaves out the structured copies of what the answer already says.
func investigateResult(id string, q Query, inv Investigation, b review.EvidenceBundle, summary bool) map[string]any {
	evidence := make([]string, 0, len(b.Items))
	for _, i := range b.Items {
		evidence = append(evidence, i.Line())
	}

	// a report with a brief form answers with it: its parts are in the
	// structured result, once
	answer := inv.Answer
	if r, ok := inv.LensReport.(lens.Briefer); ok {
		answer = r.Brief()
	}
	if len(answer) > 20000 {
		answer = answer[:20000] + "\n[answer truncated; see the structured result]"
	}

	out := map[string]any{
		"investigation_id":   id,
		"query":              q.Describe(),
		"answer_kind":        answerKindOf(&q),
		"answer":             answer,
		"incomplete":         inv.Incomplete,
		"evidence":           evidence,
		"evidence_truncated": b.Truncated,
	}
	if len(evidence) == 0 {
		out["evidence_note"] = "This answer names no stored relations to cite: it counts or lists what is stored, or " +
			"says what is missing. Say it comes from this query instead of citing an item."
	}
	if summary {
		return out
	}
	if r := inv.ThirdPartyReport; r != nil {
		vendors := make([]lens.VendorUse, 0, len(r.Vendors))
		for _, v := range r.Vendors {
			v.Witness = nil // the evidence list carries the edges
			vendors = append(vendors, v)
		}

		out["vendors"] = vendors
	}
	if r := inv.FamilyReport; r != nil {
		members := make([]map[string]any, 0, len(r.Members))
		for _, m := range r.Members {
			members = append(members, map[string]any{"organization": graph.AssetLabel(m.Organization),
				"relation": m.Relation, "evidence": m.Evidence})
		}

		family := map[string]any{"members": members, "related_domains": r.RelatedDomains}
		if r.Main != nil {
			family["main"] = graph.AssetLabel(*r.Main)
		}

		out["family"] = family
	}
	if r := inv.OrgGroupReport; r != nil {
		members := make([]map[string]any, 0, len(r.Members))
		for _, m := range r.Members {
			members = append(members, map[string]any{"organization": graph.AssetLabel(m.Organization),
				"parent_id": m.ParentID, "relationship": m.Label, "depth": m.Depth,
				"jurisdiction": m.Jurisdiction, "registration_id": m.RegistrationID})
		}

		out["org_group"] = members
	}
	if r := inv.GroupVendorReport; r != nil {
		out["group_vendors"], out["group_internal"] = r.Vendors, r.Internal
	}
	if r := inv.LensReport; r != nil {
		out["lens_report"] = r
	}
	if r := inv.TableReport; r != nil {
		rows := r.Rows
		if len(rows) > investigateMaxRows {
			rows, out["rows_truncated"] = rows[:investigateMaxRows], true
		}

		out["headers"], out["rows"] = r.Headers, rows
	}

	return out
}
