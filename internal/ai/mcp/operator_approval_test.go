// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v6/internal/collect"
)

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
