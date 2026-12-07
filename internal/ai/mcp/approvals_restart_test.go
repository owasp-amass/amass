// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func approveAt(t *testing.T, link string) (int, string) {
	t.Helper()
	resp, err := http.PostForm(link, url.Values{"decision": {"approve"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(body)
}

// A link is kept in its file under a hash of its ID, and a server started
// again carries it out by making its call again, once.
func TestApprovalLinkKeptAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "approvals.json")
	before := &ApprovalLinks{BaseURL: "http://127.0.0.1:1", Path: path}
	call := &ApprovalCall{Tool: "review_proposal", Args: json.RawMessage(`{"proposal_id":"p1","decision":"approve"}`),
		Client: "test-client"}
	link, _, err := before.NewCall("Approve p1?", call, func() (string, error) { return "done", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := link[strings.LastIndex(link, "/")+1:]

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), id) || !strings.Contains(string(data), keyOf(id)) ||
		!strings.Contains(string(data), `"tool":"review_proposal"`) {
		t.Errorf("kept = %s", data)
	}
	if fi, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file's mode is %v", fi.Mode().Perm())
	}

	// the server restarts: the link is not in memory, only in the file
	after := &ApprovalLinks{BaseURL: "http://127.0.0.1:1", Path: path}
	var got ApprovalCall
	var shown string
	after.SetReplay(func(_ context.Context, c ApprovalCall, message string) (string, error) {
		got, shown = c, message
		return "replayed", nil
	})
	srv := httptest.NewServer(after)
	defer srv.Close()

	resp, err := http.Get(srv.URL + approvalPrefix + id)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "Approve p1?") {
		t.Errorf("page = %d %s", resp.StatusCode, page)
	}

	code, body := approveAt(t, srv.URL+approvalPrefix+id)
	if code != 200 || !strings.Contains(body, "replayed") || got.Tool != "review_proposal" ||
		got.Client != "test-client" || shown != "Approve p1?" {
		t.Errorf("approve = %d %s; call %+v, message %q", code, body, got, shown)
	}
	if code, _ := approveAt(t, srv.URL+approvalPrefix+id); code != http.StatusNotFound {
		t.Errorf("a kept link worked twice: %d", code)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), keyOf(id)) {
		t.Error("a used link is still kept")
	}

	// a link made without a call (New) is not kept
	if _, _, err := after.New("no call", func() (string, error) { return "", nil }); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "no call") {
		t.Error("a link without a call was kept")
	}
}

// An enumeration's approval link still starts it after the server restarts,
// and a replayed call that would ask for something else does nothing.
func TestApprovalSurvivesRestart(t *testing.T) {
	fx := newOperatorFixture(t)
	path := filepath.Join(t.TempDir(), "approvals.json")
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url, Path: path}
	cs := connect(t, fx.url, operatorToken, nil)
	id := planID(t, cs, "example.net", "passive")
	args := map[string]any{"target": "example.net", "plan_id": id}
	text, isErr := call(t, cs, ToolStartEnumeration, args)
	var out struct {
		URL string `json:"approval_url"`
	}
	if isErr || json.Unmarshal([]byte(text), &out) != nil || out.URL == "" {
		t.Fatalf("start = %s", text)
	}

	// the server restarts with the same file
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url, Path: path}
	if fx.engine.count() != 0 {
		t.Fatal("an enumeration started before approval")
	}
	code, body := approveAt(t, out.URL)
	if code != 200 || !strings.Contains(body, "Approved") || fx.engine.count() != 1 {
		t.Errorf("approve after restart = %d, %d enumerations: %s", code, fx.engine.count(), body)
	}

	raw, _ := json.Marshal(args)
	if _, err := fx.op.replay(context.Background(), ApprovalCall{Tool: ToolStartEnumeration, Args: raw},
		"Start something else?"); err == nil || !strings.Contains(err.Error(), "no longer") ||
		fx.engine.count() != 1 {
		t.Errorf("a changed action was replayed: %v", err)
	}
	if _, err := fx.op.replay(context.Background(), ApprovalCall{Tool: "no_such_tool"}, "x"); err == nil {
		t.Error("an unknown tool was replayed")
	}
}
