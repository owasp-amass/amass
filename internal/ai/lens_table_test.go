// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/ai/llm"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

func TestTableAnswerNeedsAttributableRows(t *testing.T) {
	goal := InvestigationGoal{Subject: PlanSubject{Type: "Organization", Name: "OWASP Foundation"},
		TargetTypes: []string{"Phone"}, Purpose: "connected", Answer: lens.LensTable,
		Columns: []lens.TableColumn{{Type: "Organization", Role: lens.ColumnController}}}
	if err := validateAnswer(goal, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}); err == nil {
		t.Fatal("a table of unattributable rows was accepted")
	}

	goal.TargetTypes = []string{"URL"}
	if err := validateAnswer(goal, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}); err != nil {
		t.Fatalf("valid table rejected: %v", err)
	}
}

// Qwen put the subject's type in the row slot of a table three times; the
// prompt and the correction now list the row types an owner can control.
func TestTableRowTypeCorrectionListsControllableTypes(t *testing.T) {
	bad := `{"subject":{"type":"Organization","field":"name","value":"OWASP Foundation"},` +
		`"target_types":["Organization"],"direction":"both","purpose":"connected","answer":"table",` +
		`"columns":[{"type":"IPAddress","role":""},{"type":"Organization","role":"controller"}]}`
	good := strings.Replace(bad, `"target_types":["Organization"]`, `"target_types":["URL"]`, 1)
	agent := func(model llm.Model) Agent {
		return Agent{Model: model, Runner: ToolRunner{Graph: graphtest.CampusWebFixture(), Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
			Limits: graph.DefaultLimits()}}
	}

	// The question names websites, so the controller row type is repaired
	// to URL without a correction.
	model := &inspectingPlannerModel{replies: []string{bad}}
	q, err := agent(model).CompileQuestion(context.Background(),
		"Please create a table with each website, it's IP address, and hosting provider within OWASP Foundation?")
	if err != nil {
		t.Fatal(err)
	}
	if q.Lens != lens.LensTable || q.TargetTypes[0] != "URL" || len(model.requests) != 1 {
		t.Fatalf("row type not repaired in one call: %+v after %d calls", q, len(model.requests))
	}

	prompt := model.requests[0][0].Text
	if !strings.Contains(prompt, "Types an owner can control:") || !strings.Contains(prompt, "URL") {
		t.Error("planner prompt does not list controllable row types")
	}

	// A question that names no type an owner controls gets the correction.
	model = &inspectingPlannerModel{replies: []string{bad, good}}
	q, err = agent(model).CompileQuestion(context.Background(),
		"Please create a table of OWASP Foundation and its hosting providers")
	if err != nil {
		t.Fatal(err)
	}
	if q.TargetTypes[0] != "URL" || len(model.requests) != 2 || len(q.PlanCorrections) != 1 {
		t.Fatalf("corrected table = %+v after %d calls", q, len(model.requests))
	}

	correction := model.requests[1][len(model.requests[1])-1].Text
	for _, want := range []string{
		"URL for websites",
		"Row types an owner can control:",
		"Netblock",
		"role controller",
	} {
		if !strings.Contains(correction, want) {
			t.Errorf("correction lacks %q: %s", want, correction)
		}
	}
}

// Live eval: Qwen returned three controller columns and no IP address
// column. The repeats collapse and the IP address column the question
// names is added, so no correction call is needed.
func TestRepeatedControllerColumnsAreRepaired(t *testing.T) {
	ctl := `{"type":"Organization","role":"controller"}`
	bad := `{"subject":{"type":"Organization","field":"name","value":"OWASP Foundation"},` +
		`"target_types":["URL"],"direction":"both","purpose":"connected","answer":"table",` +
		`"columns":[` + ctl + `,` + ctl + `,` + ctl + `]}`
	model := &plannerModel{replies: []string{bad}}

	q, err := Agent{Model: model, Runner: ToolRunner{Graph: graphtest.CampusWebFixture(), Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		Limits: graph.DefaultLimits()}}.CompileQuestion(context.Background(),
		"Please create a table with each website, it's IP address, and hosting provider within OWASP Foundation?")
	if err != nil {
		t.Fatal(err)
	}
	if model.calls != 1 || len(q.Columns) != 2 || q.Columns[0].Type != "IPAddress" ||
		q.Columns[1].Role != lens.ColumnController {
		t.Fatalf("calls=%d columns=%+v, want IPAddress then controller after one call", model.calls, q.Columns)
	}
}

// Live eval plan: "with URL, then IPAddress, then controlling Organization"
// in a table of URLs; the URL column only repeats the row.
func TestTableDropsColumnsRepeatingTheRow(t *testing.T) {
	goal := InvestigationGoal{TargetTypes: []string{"URL"}, Columns: []lens.TableColumn{{Type: "URL"}, {Type: "IPAddress"},
		{Type: "Organization", Role: lens.ColumnController}}}
	if cols := tableColumns(goal, nil); len(cols) != 2 || cols[0].Type != "IPAddress" {
		t.Fatalf("columns = %+v, want IPAddress then controller", cols)
	}

	goal.Columns = []lens.TableColumn{{Type: "URL"}}
	if cols := tableColumns(goal, nil); len(cols) != 1 {
		t.Fatalf("the only column was dropped: %+v", cols)
	}
}

// Live eval plan: "with controlling Organization" only, for a question that
// names IP addresses. The IP address column is added before the
// controller, so the controller is the IP address's hosting provider.
func TestTableAddsColumnsTheQuestionMentions(t *testing.T) {
	model := &plannerModel{replies: []string{
		`{"subject":{"type":"Organization","field":"name","value":"OWASP Foundation"},` +
			`"target_types":["URL"],"direction":"both","purpose":"connected","answer":"table",` +
			`"columns":[{"type":"Organization","role":"controller"}]}`,
	}}
	agent := Agent{Model: model, Runner: ToolRunner{Graph: graphtest.CampusWebFixture(), Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		Limits: graph.DefaultLimits()}}

	result, err := agent.AskAdaptive(context.Background(),
		"Please create a table with each website, it's IP address, and hosting provider that's within the OWASP "+
			"University organization?", AdaptiveOptions{})
	if err != nil {
		t.Fatal(err)
	}

	cols := result.Query.Columns
	if len(cols) != 2 || cols[0].Type != "IPAddress" || cols[1].Role != lens.ColumnController {
		t.Fatalf("columns = %+v, want IPAddress then controller", cols)
	}
	if !strings.Contains(result.Answer, "| https://www.owasp.org | 151.101.1.1 | FASTLY |") {
		t.Errorf("table does not show the hosting provider of the IP address:\n%s", result.Answer)
	}
	if model.calls != 1 {
		t.Errorf("repairing the chain used %d model calls, want 1", model.calls)
	}
}

func TestMentionedTypesPreferLongestPhrase(t *testing.T) {
	cat := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	got := strings.Join(mentionedTypes("each website, it's IP address, and hosting provider", cat), ",")
	if got != "IPAddress,URL" {
		t.Errorf("mentioned = %q, want IPAddress and URL (website), not StreetAddress for \"address\"", got)
	}
	if got := strings.Join(mentionedTypes("list the netblocks and ASNs",
		cat), ","); got != "AutonomousSystem,Netblock" {
		t.Errorf("mentioned = %q", got)
	}
}

// structuredPlanner returns replies in order through GenerateStructured
// and records the schema of each call.
type structuredPlanner struct {
	replies []string
	schemas []llm.JSONSchema
}

func (m *structuredPlanner) Generate(context.Context, []llm.Message, []llm.ToolSpec) (llm.Response, error) {
	return llm.Response{}, errors.New("structured generation expected")
}

func (m *structuredPlanner) GenerateStructured(_ context.Context, _ []llm.Message, s llm.JSONSchema) (llm.Response, error) {
	i := len(m.schemas)
	m.schemas = append(m.schemas, s)
	if i >= len(m.replies) {
		i = len(m.replies) - 1
	}

	return llm.Response{Text: m.replies[i]}, nil
}

// After a table with an invalid row type, the retry's schema allows only
// the table answer and controllable row types, so a schema-enforcing
// provider cannot repeat Qwen's mistake.
func TestTableRetryNarrowsTheSchema(t *testing.T) {
	bad := `{"subject":{"type":"Organization","field":"name","value":"OWASP Foundation"},` +
		`"target_types":["Organization"],"direction":"both","purpose":"connected","relationships":[],` +
		`"path_rule":"","answer":"table","columns":[{"type":"IPAddress","role":""},` +
		`{"type":"Organization","role":"controller"}]}`
	good := strings.Replace(bad, `"target_types":["Organization"]`, `"target_types":["URL"]`, 1)
	model := &structuredPlanner{replies: []string{bad, good}}

	// The question names no type an owner controls, so the row type cannot
	// be repaired from it and the retry is needed.
	q, err := Agent{Model: model, Runner: ToolRunner{Graph: graphtest.CampusWebFixture(), Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		Limits: graph.DefaultLimits()}}.CompileQuestion(context.Background(),
		"Please create a table of OWASP Foundation and its hosting providers")
	if err != nil || q.Lens != lens.LensTable || len(model.schemas) != 2 {
		t.Fatalf("q=%+v err=%v calls=%d", q, err, len(model.schemas))
	}

	props := model.schemas[1].Schema["properties"].(map[string]any)
	if enum := props["answer"].(map[string]any)["enum"].([]string); len(enum) != 1 || enum[0] != lens.LensTable {
		t.Errorf("retry answer enum = %v, want [table]", enum)
	}

	rows := props["target_types"].(map[string]any)["items"].(map[string]any)["enum"].([]string)
	if contains(rows, "Organization") || !contains(rows, "URL") || !contains(rows, "Netblock") {
		t.Errorf("retry row types = %v, want controllable types without Organization", rows)
	}
	if props["target_types"].(map[string]any)["maxItems"] != 1 {
		t.Error("retry allows more than one row type")
	}

	first := model.schemas[0].Schema["properties"].(map[string]any)["answer"].(map[string]any)["enum"].([]string)
	if len(first) != len(answerKinds) {
		t.Errorf("first attempt was narrowed: %v", first)
	}
}

// A rejected controlled answer may need another kind, so its retry keeps
// the full schema.
func TestControlledRetryKeepsTheFullSchema(t *testing.T) {
	bad := `{"subject":{"type":"Organization","field":"name","value":"OWASP Foundation"},` +
		`"target_types":["Phone"],"direction":"both","purpose":"connected","relationships":[],"path_rule":"",` +
		`"answer":"controlled","columns":[]}`
	good := strings.Replace(bad, `"answer":"controlled"`, `"answer":"paths"`, 1)
	model := &structuredPlanner{replies: []string{bad, good}}

	if _, err := (Agent{Model: model, Runner: ToolRunner{Graph: graphtest.CampusWebFixture(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, Limits: graph.DefaultLimits()}}).CompileQuestion(context.Background(),
		"What phone numbers does OWASP list?"); err != nil {
		t.Fatal(err)
	}

	enum := model.schemas[1].Schema["properties"].(map[string]any)["answer"].(map[string]any)["enum"].([]string)
	if len(enum) != len(answerKinds) {
		t.Errorf("controlled retry narrowed the answer kinds: %v", enum)
	}
}

// The schema allows exactly two column shapes, so a schema-enforcing
// provider cannot pair the controller role with a non-organization type.
func TestColumnSchemaAllowsTwoShapes(t *testing.T) {
	props := goalJSONSchema(graphtest.TestOAMCatalog, graphtest.TestOAMCatalog.SearchFields()).Schema["properties"].(map[string]any)
	shapes := props["columns"].(map[string]any)["items"].(map[string]any)["anyOf"].([]any)
	if len(shapes) != 2 {
		t.Fatalf("column shapes = %d, want 2", len(shapes))
	}

	controller := shapes[1].(map[string]any)["properties"].(map[string]any)
	if fmt.Sprint(controller["type"].(map[string]any)["enum"]) != "[Organization]" ||
		fmt.Sprint(controller["role"].(map[string]any)["enum"]) != "[controller]" {
		t.Errorf("controller shape = %v", controller)
	}
}
