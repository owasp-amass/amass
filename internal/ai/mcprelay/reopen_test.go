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

// restartingServer forgets its session once the client has initialized,
// as the MCP server does when its container restarts, and opens a new one
// on the next initialize.
type restartingServer struct {
	mu      sync.Mutex
	issued  int
	live    string
	methods []string // method and session of each request
}

func (s *restartingServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := io.ReadAll(req.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	session := req.Header.Get(sessionHeader)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods = append(s.methods, msg.Method+"|"+session)
	switch {
	case msg.Method == "initialize":
		s.issued++
		s.live = fmt.Sprintf("s%d", s.issued)
		w.Header().Set(sessionHeader, s.live)
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18"}}`, msg.ID)
	case session != s.live:
		http.Error(w, "session not found", http.StatusNotFound)
	case msg.Method == "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		if s.issued == 1 {
			s.live = "" // the server restarts
		}
	default:
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"session":"%s"}}`, msg.ID, session)
	}
}

// A request the server refuses because it no longer knows the session is
// sent again in a new session opened with the client's own initialize; the
// client gets its answer and no error.
func TestRelayReopensAForgottenSession(t *testing.T) {
	srv := &restartingServer{}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"enumeration_status"}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	r := &Relay{Endpoint: ts.URL}
	if err := r.Run(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && fmt.Sprint(m["id"]) == "2" {
			got = m
		}
	}
	if res, _ := got["result"].(map[string]any); res["session"] != "s2" {
		t.Fatalf("tool call reply = %v, want an answer in the new session s2\n%s", got, out.String())
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	want := []string{"initialize|", "notifications/initialized|s1", "tools/call|s1", "initialize|",
		"notifications/initialized|s2", "tools/call|s2"}
	if strings.Join(srv.methods, ",") != strings.Join(want, ",") {
		t.Errorf("requests = %v, want %v", srv.methods, want)
	}
}
