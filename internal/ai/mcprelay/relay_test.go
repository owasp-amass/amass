// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcprelay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeServer answers as the Amass MCP HTTP server does: initialize opens a
// session, notifications are accepted, a tool call streams its progress and
// result as server-sent events, and an unknown method is refused.
type fakeServer struct {
	mu       sync.Mutex
	seen     []string // method, session and protocol version of each request
	deleted  string
	badToken bool
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Authorization") != "Bearer secret" {
		f.mu.Lock()
		f.badToken = true
		f.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if req.Method == http.MethodDelete {
		f.mu.Lock()
		f.deleted = req.Header.Get(sessionHeader)
		f.mu.Unlock()
		return
	}

	body, _ := io.ReadAll(req.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	f.mu.Lock()
	f.seen = append(f.seen, fmt.Sprintf("%s|%s|%s", msg.Method, req.Header.Get(sessionHeader),
		req.Header.Get(versionHeader)))
	f.mu.Unlock()

	switch msg.Method {
	case "initialize":
		w.Header().Set(sessionHeader, "s1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18"}}`, msg.ID)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/call":
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\","+
			"\"params\":{\"progress\":1}}\n\n")
		_, _ = fmt.Fprintf(w, "id: 2\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\n"+
			"data: \"result\":{\"links\":\"http://127.0.0.1:18090/viz/x\"}}\n\n", msg.ID)
	default:
		http.Error(w, "unknown method", http.StatusBadRequest)
	}
}

func lines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var msgs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not one JSON message a line: %q", l)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

func TestRelayCarriesTheSession(t *testing.T) {
	fake := &fakeServer{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"visualize"}}`,
		`{"jsonrpc":"2.0","id":"three","method":"bogus"}`,
		`not json`,
	}, "\n") + "\n"
	var out bytes.Buffer
	r := &Relay{Endpoint: srv.URL, Token: "secret"}
	if err := r.Run(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}

	byID := map[string]map[string]any{}
	var progress bool
	for _, m := range lines(t, out.String()) {
		if m["method"] == "notifications/progress" {
			progress = true
			continue
		}
		byID[fmt.Sprint(m["id"])] = m
	}
	if res, _ := byID["1"]["result"].(map[string]any); res["protocolVersion"] != "2025-06-18" {
		t.Errorf("initialize reply = %v", byID["1"])
	}
	if res, _ := byID["2"]["result"].(map[string]any); res["links"] == nil || !progress {
		t.Errorf("tool call reply = %v, progress %v", byID["2"], progress)
	}
	if e, _ := byID["three"]["error"].(map[string]any); e == nil || !strings.Contains(fmt.Sprint(e["message"]), "400") {
		t.Errorf("a refused request = %v", byID["three"])
	}
	if e, _ := byID["<nil>"]["error"].(map[string]any); e == nil {
		t.Errorf("a line that is not JSON had no error: %s", out.String())
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.seen[0] != "initialize||" {
		t.Errorf("initialize sent %q", fake.seen[0])
	}
	for _, s := range fake.seen[1:] {
		if !strings.HasSuffix(s, "|s1|2025-06-18") {
			t.Errorf("a later message lacked the session or version: %q", s)
		}
	}
	if fake.deleted != "s1" || fake.badToken {
		t.Errorf("session ended %q, bad token %v", fake.deleted, fake.badToken)
	}
}

// A server the relay cannot reach, or one that refuses the token, still
// answers each request, so the client does not wait forever.
func TestRelayAnswersWhenTheServerCannot(t *testing.T) {
	fake := &fakeServer{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	for _, r := range []*Relay{{Endpoint: srv.URL, Token: "wrong"}, {Endpoint: "http://127.0.0.1:1/mcp"}} {
		var out bytes.Buffer
		in := `{"jsonrpc":"2.0","id":7,"method":"initialize"}` + "\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}`
		if err := r.Run(context.Background(), strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		msgs := lines(t, out.String())
		if len(msgs) != 1 || fmt.Sprint(msgs[0]["id"]) != "7" || msgs[0]["error"] == nil {
			t.Errorf("%s: %s", r.Endpoint, out.String())
		}
	}
	if (&Relay{}).Run(context.Background(), strings.NewReader(""), io.Discard) == nil {
		t.Error("a relay with no endpoint ran")
	}
}
