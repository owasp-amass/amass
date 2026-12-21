// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/config"
	client "github.com/owasp-amass/amass/v5/engine/api/client/v1"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

type fakeEngine struct {
	mu       sync.Mutex
	sessions map[uuid.UUID]bool
	seeded   []oam.Asset
	configs  []*config.Config
}

func (f *fakeEngine) NewSession(_ context.Context, cfg *config.Config) (*client.CreateSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.New()
	f.sessions[id] = true
	f.configs = append(f.configs, cfg)
	return &client.CreateSessionResponse{SessionToken: id.String(), JobID: id.String()}, nil
}

func (f *fakeEngine) SessionWorkers(_ context.Context, token uuid.UUID) ([]et.WorkerStats, error) {
	return []et.WorkerStats{{Worker: token.String(), Live: true, Leased: 1, Done: 2, ModelCalls: 3},
		{Worker: "gone", Done: 1, ModelCalls: 4}}, nil
}

// SessionScope answers one scope organization and one FQDN.
func (f *fakeEngine) SessionScope(_ context.Context, _ uuid.UUID, atype oam.AssetType) ([]oam.Asset, error) {
	switch atype {
	case oam.Organization:
		return []oam.Asset{&oamorg.Organization{ID: "owasp foundation", Name: "owasp foundation"}}, nil
	case oam.FQDN:
		return []oam.Asset{&oamdns.FQDN{Name: "owasp.org"}}, nil
	}
	return nil, errors.New("session scope not found for the selected asset type")
}

// SessionStanding answers an organization the gate holds, which matches a
// scope organization only nearly.
func (f *fakeEngine) SessionStanding(_ context.Context, _ uuid.UUID, id string) (*et.StandingReport, error) {
	if id != "42" {
		return nil, errors.New("asset not found")
	}
	return &et.StandingReport{Standing: et.Unconsidered, Own: et.Unconsidered,
		NearMatch: "Organization owasp foundation", NearAccuracy: 90, Held: true}, nil
}

func (f *fakeEngine) CreateAsset(_ context.Context, _ uuid.UUID, a oam.Asset) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seeded = append(f.seeded, a)
	return "1", nil
}

func (f *fakeEngine) SessionStats(context.Context, uuid.UUID) (*et.SessionStats, error) {
	return &et.SessionStats{WorkItemsCompleted: 1, WorkItemsTotal: 3}, nil
}

func (f *fakeEngine) TerminateSession(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, id)
	return nil
}

func (f *fakeEngine) ListSessions(context.Context) ([]uuid.UUID, error) { return nil, nil }

func (f *fakeEngine) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seeded)
}

const (
	readerToken   = "reader-token-0123456789-0123456789-0123"
	operatorToken = "operator-token-0123456789-0123456789-01"
)

type operatorFixture struct {
	url    string
	engine *fakeEngine
	store  *secrets.Store
	op     *Operator
}

func newOperatorFixture(t *testing.T) *operatorFixture {
	t.Helper()
	dir := t.TempDir()
	enc, _ := secrets.NewKey()
	key, _ := secrets.ParseKey(enc)
	store := secrets.Open(&secrets.FakeDB{}, key)
	keyed := map[string][]string{"Shodan": {"apikey"}, "Censys": {"username", "secret"}}

	f := &fakeEngine{sessions: map[uuid.UUID]bool{}}
	m := &collect.Manager{Engine: f, Config: func() (*config.Config, error) { return config.NewConfig(), nil },
		PollInterval: time.Hour}
	t.Cleanup(m.Close)
	op := &Operator{Collect: m, Journal: &review.Journal{Path: filepath.Join(dir, "review.jsonl")}, Keyed: keyed,
		Secrets: store, KeyLinks: &KeyLinks{Store: store, Keyed: keyed}}
	svc := NewHTTPServer(ai.ToolRunner{Limits: graph.DefaultLimits()}, readerToken)
	svc.OperatorToken, svc.Operator = operatorToken, op
	// The mux is built per request so a test can add pages after start.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	op.KeyLinks.BaseURL = server.URL
	return &operatorFixture{url: server.URL, engine: f, store: store, op: op}
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// connect opens a session with the SDK's client, which uses the newest
// protocol: approval requests come back as input-required results.
func connect(t *testing.T, url, token string, elicit func(*mcp.ElicitRequest) (*mcp.ElicitResult, error)) *mcp.ClientSession {
	t.Helper()
	var opts *mcp.ClientOptions
	if elicit != nil {
		opts = &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return elicit(r)
		}}
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, opts)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token, http.DefaultTransport}}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) map[string]bool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}

	out := map[string]bool{}
	for _, tool := range res.Tools {
		out[tool.Name] = true
	}

	return out
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}

	return text.String(), res.IsError
}

func planID(t *testing.T, cs *mcp.ClientSession, target, mode string) string {
	t.Helper()
	text, isErr := call(t, cs, ToolPlanEnumeration, map[string]any{"target": target, "mode": mode})
	if isErr {
		t.Fatalf("plan: %s", text)
	}

	var out struct{ Plan collect.Plan }
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}

	return out.Plan.ID
}

func TestOperatorToolsNeedTheOperatorToken(t *testing.T) {
	fx := newOperatorFixture(t)
	reader := toolNames(t, connect(t, fx.url, readerToken, nil))
	if reader[ToolStartEnumeration] || reader[ToolReviewProposal] || !reader["walk_relations"] {
		t.Errorf("reader tools = %v", reader)
	}

	operator := toolNames(t, connect(t, fx.url, operatorToken, nil))
	for _, name := range []string{ToolPlanEnumeration, ToolStartEnumeration, ToolEnumerationStatus,
		ToolStopEnumeration, ToolListProposals, ToolWatchDecisions, ToolReviewProposal, ToolDataSources,
		ToolDataSourceKey, ToolContribute, ToolScopeView, "walk_relations"} {
		if !operator[name] {
			t.Errorf("operator tools lack %s", name)
		}
	}
}

// Every tool's input schema is one strict clients accept: an object whose
// required list, when present, is an array.
func TestToolSchemasAreValid(t *testing.T) {
	fx := newOperatorFixture(t)
	res, err := connect(t, fx.url, operatorToken, nil).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		data, _ := json.Marshal(tool.InputSchema)
		var schema map[string]any
		if err := json.Unmarshal(data, &schema); err != nil || schema["type"] != "object" {
			t.Errorf("%s schema = %s", tool.Name, data)
		}
		if req, ok := schema["required"]; ok {
			if _, isArray := req.([]any); !isArray {
				t.Errorf("%s required = %v", tool.Name, req)
			}
		}
	}
}

func TestStartEnumerationAsksTheUser(t *testing.T) {
	fx := newOperatorFixture(t)
	var asked []string
	answer := "decline"
	cs := connect(t, fx.url, operatorToken, func(r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		asked = append(asked, r.Params.Message)
		if answer == "accept" {
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
		}

		return &mcp.ElicitResult{Action: answer}, nil
	})

	id := planID(t, cs, "Example.com", "active")
	if text, isErr := call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.com", "mode": "active",
		"plan_id": "wrong"}); !isErr || !strings.Contains(text, "does not match") {
		t.Errorf("a mismatched plan_id started: %s", text)
	}

	text, isErr := call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.com", "mode": "active",
		"plan_id": id})
	if !isErr || !strings.Contains(text, "did not approve") || fx.engine.count() != 0 {
		t.Fatalf("a declined enumeration started: %s", text)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "ACTIVE enumeration of domain example.com") {
		t.Errorf("approval prompt = %q", asked)
	}

	answer = "accept"
	text, isErr = call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.com", "mode": "active",
		"plan_id": id})
	if isErr || fx.engine.count() != 1 {
		t.Fatalf("an approved enumeration did not start: %s", text)
	}

	var started struct{ Run collect.Run }
	if err := json.Unmarshal([]byte(text), &started); err != nil || started.Run.State != collect.StateRunning ||
		!strings.Contains(started.Run.ApprovedBy, "test-client (approval dialog)") {
		t.Fatalf("run = %+v (%v)", started.Run, err)
	}

	// a run's plan reads as approved: the run started only once it was
	if started.Run.Plan.Status != collect.StatusApproved {
		t.Errorf("a started run's plan says %q", started.Run.Plan.Status)
	}
	status, _ := call(t, cs, ToolEnumerationStatus, map[string]any{})
	if !strings.Contains(status, started.Run.ID) || strings.Contains(status, collect.StatusApprovalRequired) {
		t.Errorf("status lacks the run, or its plan reads as awaiting approval: %s", status)
	}
	one, _ := call(t, cs, ToolEnumerationStatus, map[string]any{"run_id": started.Run.ID})
	if !strings.Contains(one, `"workers"`) || !strings.Contains(one, `"done": 2`) ||
		!strings.Contains(one, `"model_calls": 7`) {
		t.Errorf("a running run's status lacks its workers or the job's model calls: %s", one)
	}

	// The running run's scope, and why an asset the gate holds stands where it does.
	scope, isErr := call(t, cs, ToolScopeView, map[string]any{"run_id": started.Run.ID, "asset_id": "42"})
	if isErr || !strings.Contains(scope, `"owasp foundation"`) || !strings.Contains(scope, `"FQDN": 1`) ||
		!strings.Contains(scope, `"Netblock": 0`) || !strings.Contains(scope, `"near_accuracy": 90`) ||
		!strings.Contains(scope, `"held": true`) {
		t.Errorf("scope view = %s", scope)
	}
	if text, isErr := call(t, cs, ToolScopeView, map[string]any{"run_id": started.Run.ID, "asset_id": "7"}); !isErr ||
		!strings.Contains(text, "asset not found") {
		t.Errorf("an unknown asset's standing = %s", text)
	}

	if text, isErr := call(t, cs, ToolStopEnumeration, map[string]any{"run_id": started.Run.ID}); isErr ||
		!strings.Contains(text, collect.StateStopped) {
		t.Errorf("stop: %s", text)
	}
	if text, isErr := call(t, cs, ToolScopeView, map[string]any{"run_id": started.Run.ID}); !isErr ||
		!strings.Contains(text, "has ended") {
		t.Errorf("a stopped run's scope view = %s", text)
	}
}

// A client without an approval dialog relies on its own tool approval,
// unless the server requires the dialog.
func TestClientsWithoutApprovalDialogs(t *testing.T) {
	fx := newOperatorFixture(t)
	cs := connect(t, fx.url, operatorToken, nil)
	id := planID(t, cs, "AS64500", "")
	if text, isErr := call(t, cs, ToolStartEnumeration, map[string]any{"target": "AS64500", "plan_id": id}); isErr ||
		!strings.Contains(text, "client tool approval") {
		t.Fatalf("start without a dialog: %s", text)
	}

	fx.op.RequireConfirmation = true
	id = planID(t, cs, "8.8.8.0/24", "passive")
	if text, isErr := call(t, cs, ToolStartEnumeration,
		map[string]any{"target": "8.8.8.0/24", "plan_id": id}); !isErr ||
		!strings.Contains(text, "cannot show an approval dialog") {
		t.Errorf("a required dialog was skipped: %s", text)
	}
}

// A client on an older protocol version gets the approval request on the
// tool call's event stream and answers it with a separate POST.
func TestApprovalOnOlderProtocol(t *testing.T) {
	fx := newOperatorFixture(t)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",` +
		`"capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"old-client","version":"1"}}}`
	code, header, _ := postSSE(t, fx.url, operatorToken, "", init)
	session := header.Get("Mcp-Session-Id")
	if code != 200 || session == "" {
		t.Fatalf("initialize: %d", code)
	}

	postSSE(t, fx.url, operatorToken, session, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	id := collect.PlanID("domain", "example.org", collect.Passive)
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"start_enumeration",` +
		`"arguments":{"target":"example.org","plan_id":"` + id + `"}}}`
	req, _ := http.NewRequest("POST", fx.url+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	req.Header.Set("Mcp-Session-Id", session)
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	lines := bufio.NewScanner(resp.Body)
	var result string
	var seen []string
	defer func() {
		if t.Failed() {
			t.Logf("status %d, stream:\n%s", resp.StatusCode, strings.Join(seen, "\n"))
		}
	}()
	for lines.Scan() {
		seen = append(seen, lines.Text())
		data, ok := strings.CutPrefix(lines.Text(), "data: ")
		if !ok {
			continue
		}

		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(data), &msg) != nil {
			continue
		}
		if msg.Method == "elicitation/create" {
			reply := `{"jsonrpc":"2.0","id":` + string(msg.ID) +
				`,"result":{"action":"accept","content":{"approve":true}}}`
			if code, _, _ := postSSE(t, fx.url, operatorToken, session, reply); code != 202 {
				t.Fatalf("approval reply: %d", code)
			}

			continue
		}
		if string(msg.ID) == "7" {
			result = string(msg.Result) + string(msg.Error)
			break
		}
	}
	if !strings.Contains(result, collect.StateRunning) || fx.engine.count() != 1 {
		t.Fatalf("result = %s", result)
	}
}

func postSSE(t *testing.T, base, token, session, body string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()
	// Read the whole response, as a client does: the server finishes
	// registering a session only once its initialize stream ends.
	var out strings.Builder
	data, _ := io.ReadAll(resp.Body)
	out.Write(data)
	return resp.StatusCode, resp.Header, out.String()
}

func TestSessionsBelongToTheirToken(t *testing.T) {
	fx := newOperatorFixture(t)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",` +
		`"capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	code, header, _ := post(t, fx.url, readerToken, "", init)
	if code != 200 {
		t.Fatalf("initialize: %d", code)
	}
	if code, _, _ := post(t, fx.url, operatorToken, header.Get("Mcp-Session-Id"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); code != 404 {
		t.Errorf("a reader session was used with the operator token: %d", code)
	}
}

func TestDataSourceKeyLink(t *testing.T) {
	fx := newOperatorFixture(t)
	cs := connect(t, fx.url, operatorToken, nil)
	text, isErr := call(t, cs, ToolDataSources, map[string]any{})
	if isErr || !strings.Contains(text, "Shodan") {
		t.Fatalf("data sources: %s", text)
	}

	text, isErr = call(t, cs, ToolDataSourceKey, map[string]any{"source": "Shodan"})
	if isErr {
		t.Fatal(text)
	}

	var link struct{ URL string }
	if err := json.Unmarshal([]byte(text), &link); err != nil || !strings.HasPrefix(link.URL, fx.url+keyLinkPrefix) {
		t.Fatalf("link = %s", text)
	}

	page, err := http.Get(link.URL)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if page.StatusCode != 200 || !strings.Contains(string(body), "Shodan credentials") {
		t.Fatalf("form = %d %s", page.StatusCode, body)
	}

	resp, err := http.PostForm(link.URL, url.Values{"apikey": {"sk-test-123"}, "account": {"account"}})
	if err != nil {
		t.Fatal(err)
	}

	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Saved") || strings.Contains(string(body), "sk-test") {
		t.Fatalf("post = %d %s", resp.StatusCode, body)
	}

	if values, _, _ := fx.store.Values(); values["shared"]["Shodan"]["apikey"] != "sk-test-123" {
		t.Errorf("key not stored: %v", values)
	}

	// The link works once.
	resp, err = http.PostForm(link.URL, url.Values{"apikey": {"again"}})
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("a used link worked again: %d", resp.StatusCode)
	}

	text, _ = call(t, cs, ToolDataSources, map[string]any{})
	var st struct {
		Configured []string `json:"configured"`
	}
	if err := json.Unmarshal([]byte(text), &st); err != nil || len(st.Configured) != 1 {
		t.Errorf("after: %s", text)
	}
}

func TestReviewToolsReadTheJournal(t *testing.T) {
	fx := newOperatorFixture(t)
	cs := connect(t, fx.url, operatorToken, nil)
	if text, isErr := call(t, cs, ToolListProposals, map[string]any{}); isErr {
		t.Errorf("list proposals: %s", text)
	}

	text, isErr := call(t, cs, ToolReviewProposal, map[string]any{"proposal_id": "own-missing", "decision": "reject"})
	if !isErr || !strings.Contains(text, "own-missing") {
		t.Errorf("reject of a missing proposal: %s", text)
	}
}

// wait_for_proposals starts from now, then returns a proposal written while it
// waits; with announcements off it says so instead of watching.
func TestWatchDecisionsReturnsItemsWrittenWhileWaiting(t *testing.T) {
	defer func(d time.Duration) { decisionPoll = d }(decisionPoll)
	decisionPoll = 20 * time.Millisecond

	fx := newOperatorFixture(t)
	cs := connect(t, fx.url, operatorToken, nil)

	text, isErr := call(t, cs, ToolWatchDecisions, map[string]any{})
	if isErr || !strings.Contains(text, "turned off") {
		t.Fatalf("with announcements off = %s", text)
	}

	fx.op.AnnounceDecisions = true
	text, isErr = call(t, cs, ToolWatchDecisions, map[string]any{})
	var base struct {
		Cursor string `json:"cursor"`
	}
	if isErr || json.Unmarshal([]byte(text), &base) != nil || base.Cursor == "" {
		t.Fatalf("baseline = %s", text)
	}

	edge := lens.ProposedEdge{FromID: "1", FromType: "ContactRecord", From: "https://rdap.example/alumni",
		Label: "organization", RelationType: "SimpleRelation", ToID: "2", ToType: "Organization",
		To: "Synthetic University"}
	p := review.OwnershipProposal{ID: review.ProposalID(edge), Owner: "Synthetic University", OwnerID: "2",
		Asset: edge.From, AssetID: "1", AssetType: "ContactRecord", Edge: edge, Score: 0.9,
		Decision: lens.GapPropose, Signals: []string{"identity via phone"}}
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = fx.op.Journal.SubmitOwnership([]review.OwnershipProposal{p})
	}()

	text, isErr = call(t, cs, ToolWatchDecisions, map[string]any{"cursor": base.Cursor, "wait_seconds": 5})
	var got lenscli.DecisionChanges
	if isErr || json.Unmarshal([]byte(text), &got) != nil {
		t.Fatalf("watch = %s", text)
	}
	if len(got.Items) != 1 || got.Items[0].ID != p.ID || got.Items[0].Status != lenscli.DecisionPending ||
		got.Cursor == base.Cursor {
		t.Errorf("watch returned %s", text)
	}

	// Nothing new: the call waits out its time and returns no items.
	text, isErr = call(t, cs, ToolWatchDecisions, map[string]any{"cursor": got.Cursor, "wait_seconds": 0})
	var none lenscli.DecisionChanges
	if isErr || json.Unmarshal([]byte(text), &none) != nil || len(none.Items) != 0 || none.Cursor != got.Cursor {
		t.Errorf("idle watch = %s", text)
	}
}

func TestPlanForReadsTargets(t *testing.T) {
	cases := map[string]string{"example.com": "domain", "8.8.8.8": "ip", "8.8.8.0/24": "cidr", "AS15169": "asn",
		"15169": "asn"}
	for target, want := range cases {
		if p := planFor(target, "", nil, collect.Options{}); p.ScopeType != want || p.Mode != collect.Passive {
			t.Errorf("%s = %+v", target, p)
		}
	}
	if p := planFor("example.com", "loud", nil, collect.Options{}); p.Status != collect.StatusUnsupported {
		t.Errorf("unknown mode planned: %+v", p)
	}
}

// Without an approval dialog, an HTTP server hands the assistant a link the
// user opens to approve; nothing happens before they do.
func TestApprovalLinks(t *testing.T) {
	fx := newOperatorFixture(t)
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url}
	cs := connect(t, fx.url, operatorToken, nil)
	start := func() string {
		id := planID(t, cs, "example.net", "passive")
		text, isErr := call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.net", "plan_id": id})
		var out struct {
			Status string
			URL    string `json:"approval_url"`
		}
		if isErr || json.Unmarshal([]byte(text), &out) != nil || out.Status != "awaiting_approval" ||
			!strings.HasPrefix(out.URL, fx.url+approvalPrefix) {
			t.Fatalf("start = %s", text)
		}

		return out.URL
	}

	link := start()
	if fx.engine.count() != 0 {
		t.Fatal("an enumeration started before approval")
	}

	page, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if !strings.Contains(string(body), "PASSIVE enumeration of domain example.net") || fx.engine.count() != 0 {
		t.Fatalf("approval page: %s", body)
	}
	if resp, err := http.PostForm(link, url.Values{"decision": {"decline"}}); err != nil || fx.engine.count() != 0 {
		t.Fatalf("decline: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	link = start()
	resp, err := http.PostForm(link, url.Values{"decision": {"approve"}})
	if err != nil {
		t.Fatal(err)
	}

	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if fx.engine.count() != 1 || !strings.Contains(string(body), "approval link") {
		t.Fatalf("approve: %s", body)
	}
	if resp, _ := http.PostForm(link,
		url.Values{"decision": {"approve"}}); resp.StatusCode != 404 || fx.engine.count() != 1 {
		t.Error("an approval link worked twice")
	}
}

// A watch is approved once and then runs its plan on a schedule.
func TestWatchTools(t *testing.T) {
	fx := newOperatorFixture(t)
	fx.op.Watches = &collect.Watches{Manager: fx.op.Collect}
	approve := func(*mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
	}
	cs := connect(t, fx.url, operatorToken, approve)
	id := planID(t, cs, "watch.example", "passive")
	if text, isErr := call(t, cs, ToolWatchTarget, map[string]any{"target": "watch.example", "plan_id": id,
		"every_hours": 1}); !isErr {
		t.Errorf("an hourly watch was accepted: %s", text)
	}

	text, isErr := call(t, cs, ToolWatchTarget, map[string]any{"target": "watch.example", "plan_id": id,
		"every_hours": 24})
	if isErr {
		t.Fatal(text)
	}

	var out struct{ Watch collect.Watch }
	if err := json.Unmarshal([]byte(text), &out); err != nil || out.Watch.ID == "" {
		t.Fatalf("watch = %s", text)
	}

	fx.op.Watches.Tick(context.Background())
	if fx.engine.count() != 1 {
		t.Error("the watch did not start its first run")
	}
	if text, _ := call(t, cs, ToolListWatches, map[string]any{}); !strings.Contains(text, out.Watch.ID) {
		t.Errorf("list: %s", text)
	}
	if text, isErr := call(t, cs, ToolStopWatch, map[string]any{"watch_id": out.Watch.ID}); isErr {
		t.Errorf("stop: %s", text)
	}
	if len(fx.op.Watches.List()) != 0 {
		t.Error("the watch was not removed")
	}
}

// The instructions a client gets must agree with the tools it has: a
// reader is told it cannot start enumerations, and an operator is not, so
// an assistant does not decline an enumeration the user asked for.
func TestInstructionsMatchTheConnection(t *testing.T) {
	fx := newOperatorFixture(t)

	reader := connect(t, fx.url, readerToken, nil).InitializeResult().Instructions
	if !strings.Contains(reader, "never starts an enumeration") || strings.Contains(reader, "Operator mode") {
		t.Errorf("the reader's instructions do not say it is read-only:\n%s", reader)
	}

	operator := connect(t, fx.url, operatorToken, nil).InitializeResult().Instructions
	if strings.Contains(operator, "never starts an enumeration") || strings.Contains(operator, "read-only access") ||
		!strings.Contains(operator, "Operator mode") || !strings.Contains(operator, "rather than declining") {
		t.Errorf("the operator's instructions contradict its tools:\n%s", operator)
	}
}

// An enumeration of a domain with the organization's AS and netblock in
// scope, allowing expansion: the plan, the approval prompt, the session's
// scope and its seeds all carry every target.
func TestStartEnumerationWithMoreTargetsAndExpansion(t *testing.T) {
	fx := newOperatorFixture(t)
	var asked []string
	cs := connect(t, fx.url, operatorToken, func(r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		asked = append(asked, r.Params.Message)
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
	})

	args := map[string]any{"target": "utica.edu", "mode": "active", "also": []string{"AS26808", "72.237.4.0/24"},
		"expand": true}
	text, isErr := call(t, cs, ToolPlanEnumeration, args)
	if isErr {
		t.Fatalf("plan: %s", text)
	}

	var out struct{ Plan collect.Plan }
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Plan.Also) != 2 || !out.Plan.Expand || !strings.Contains(out.Plan.Effects, "Scope expansion") {
		t.Fatalf("plan = %+v", out.Plan)
	}

	// the ID covers the added targets and expansion
	narrow := map[string]any{"target": "utica.edu", "mode": "active", "also": []string{"AS26808"}, "expand": true,
		"plan_id": out.Plan.ID}
	if text, isErr := call(t, cs, ToolStartEnumeration, narrow); !isErr || !strings.Contains(text, "does not match") {
		t.Errorf("a plan_id started a different scope: %s", text)
	}

	args["plan_id"] = out.Plan.ID
	if text, isErr = call(t, cs, ToolStartEnumeration, args); isErr {
		t.Fatalf("start: %s", text)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "ACTIVE enumeration of domain utica.edu with asn 26808, "+
		"cidr 72.237.4.0/24, allowing scope expansion") {
		t.Errorf("approval prompt = %q", asked)
	}

	fx.engine.mu.Lock()
	defer fx.engine.mu.Unlock()
	if len(fx.engine.configs) != 1 || len(fx.engine.seeded) != 3 {
		t.Fatalf("%d sessions, %d seeds", len(fx.engine.configs), len(fx.engine.seeded))
	}

	cfg := fx.engine.configs[0]
	if !cfg.Widens() || !cfg.Active || len(cfg.Scope.Domains) != 1 || len(cfg.Scope.ASNs) != 1 ||
		cfg.Scope.ASNs[0] != 26808 || len(cfg.Scope.CIDRs) != 1 || cfg.Scope.CIDRs[0].String() != "72.237.4.0/24" {
		t.Errorf("session scope = %+v, widens %v", cfg.Scope, cfg.Widens())
	}
}

// read_documents is an operator tool, and without options.ai.documents it refuses
// before asking the user anything: the main model never reads documents.
func TestReadDocumentsNeedsTheDocumentModel(t *testing.T) {
	fx := newOperatorFixture(t)
	if toolNames(t, connect(t, fx.url, readerToken, nil))[ToolReadDocuments] {
		t.Error("readers are offered read_documents")
	}

	cs := connect(t, fx.url, operatorToken, nil)
	if !toolNames(t, cs)[ToolReadDocuments] {
		t.Fatal("operators are not offered read_documents")
	}
	text, isErr := call(t, cs, ToolReadDocuments, map[string]any{"domain": "example.com"})
	if !isErr || !strings.Contains(text, "options.ai.documents") {
		t.Errorf("read_documents without a document model = %q (error %v)", text, isErr)
	}
}
