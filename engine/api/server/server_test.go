// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
)

// manager holds the sessions a test makes, and records the cancelled ones.
type manager struct {
	mu        sync.Mutex
	t         *testing.T
	sessions  map[uuid.UUID]et.Session
	cancelled chan uuid.UUID
}

func (m *manager) NewSession(cfg *config.Config) (et.Session, error) {
	if len(cfg.Domains()) == 0 {
		return nil, errors.New("no scope")
	}

	s := plugintest.NewSession(m.t)
	if err := m.AddSession(s); err != nil {
		return nil, err
	}
	return s, nil
}

func (m *manager) AddSession(s et.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sessions[s.ID()] = s
	return nil
}

func (m *manager) CancelSession(id uuid.UUID) { m.cancelled <- id }

func (m *manager) GetSession(id uuid.UUID) et.Session {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.sessions[id]
}

func (m *manager) GetSessions() []et.Session {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []et.Session
	for _, s := range m.sessions {
		out = append(out, s)
	}

	return out
}

func (m *manager) Shutdown() {}

// TestMain keeps the engine's credentials out of the tests' environment; a
// test that needs them sets its own.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("AMASS_ENGINE_USER")
	_ = os.Unsetenv("AMASS_ENGINE_PASSWORD")
	os.Exit(m.Run())
}

func newServer(t *testing.T) (http.Handler, *manager, *plugintest.Dispatcher) {
	t.Helper()

	mgr := &manager{t: t, sessions: map[uuid.UUID]et.Session{}, cancelled: make(chan uuid.UUID, 1)}
	disp := &plugintest.Dispatcher{}
	srv, err := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), disp, mgr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(srv.cancel)

	return srv.srv.Handler, mgr, disp
}

func do(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()

	return send(t, h, localRequest(method, path, body))
}

// localRequest is a request from a client on the engine's own host, as the
// engine answers without credentials.
func localRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr, req.Host = "127.0.0.1:50000", "127.0.0.1:4000"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func send(t *testing.T, h http.Handler, req *http.Request) (int, map[string]any) {
	t.Helper()

	method, path := req.Method, req.URL.Path
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s answered %d with a body that is not JSON: %q", method, path, rec.Code, rec.Body.String())
		}
	}

	return rec.Code, out
}

func TestHealthAndUnknownRoutes(t *testing.T) {
	h, _, _ := newServer(t)

	if code, out := do(t, h, http.MethodGet, "/api/v1/health", ""); code != http.StatusOK || out["result"] == nil {
		t.Errorf("health gave %d %v", code, out)
	}
	if code, out := do(t, h, http.MethodGet, "/api/v1/nothing", ""); code != http.StatusNotFound ||
		out["code"] != float64(http.StatusNotFound) {
		t.Errorf("an unknown route gave %d %v", code, out)
	}
	if code, _ := do(t, h, http.MethodPut, "/api/v1/health", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("a wrong method gave %d", code)
	}
	if code, _ := do(t, h, http.MethodGet, "/api/v1/sessions/not-a-uuid/stats", ""); code != http.StatusNotFound {
		t.Errorf("a malformed session token gave %d", code)
	}
}

// A session is created from a configuration, listed, reported on and
// terminated.
func TestSessionLifecycle(t *testing.T) {
	h, mgr, _ := newServer(t)

	// an engine with no sessions says so, so a client can tell a session is gone
	if code, out := do(t, h, http.MethodGet, "/api/v1/sessions/list", ""); code != http.StatusOK ||
		len(out["sessionTokens"].([]any)) != 0 {
		t.Errorf("listing no sessions gave %d %v", code, out)
	}
	if code, _ := do(t, h, http.MethodPost, "/api/v1/sessions", "{not json"); code != http.StatusBadRequest {
		t.Errorf("a malformed configuration gave %d", code)
	}
	if code, _ := do(t, h, http.MethodPost, "/api/v1/sessions", "[1,2]"); code != http.StatusBadRequest {
		t.Errorf("a configuration that is not an object gave %d", code)
	}
	if code, _ := do(t, h, http.MethodPost, "/api/v1/sessions", "{}"); code != http.StatusBadRequest {
		t.Errorf("a configuration without a scope gave %d", code)
	}

	code, out := do(t, h, http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	token, _ := out["sessionToken"].(string)
	if code != http.StatusCreated || uuid.Validate(token) != nil {
		t.Fatalf("creating a session gave %d %v", code, out)
	}

	if code, out := do(t, h, http.MethodGet, "/api/v1/sessions/list", ""); code != http.StatusOK ||
		len(out["sessionTokens"].([]any)) != 1 {
		t.Errorf("listing gave %d %v", code, out)
	}
	if code, out := do(t, h, http.MethodGet, "/api/v1/sessions/"+token+"/stats", ""); code != http.StatusOK ||
		out["workItemsCompleted"] != float64(0) {
		t.Errorf("stats gave %d %v", code, out)
	}
	if code, _ := do(t, h, http.MethodGet, "/api/v1/sessions/"+uuid.NewString()+"/stats", ""); code !=
		http.StatusNotFound {
		t.Errorf("an unknown session's stats gave %d", code)
	}

	if code, _ := do(t, h, http.MethodDelete, "/api/v1/sessions/"+token, ""); code != http.StatusNoContent {
		t.Errorf("terminating gave %d", code)
	}
	if id := <-mgr.cancelled; id.String() != token {
		t.Errorf("session %s was cancelled, want %s", id, token)
	}
}

// Assets added one at a time or in bulk are stored once and dispatched,
// and the scope reports what the session's scope holds.
func TestAddAssetsAndScope(t *testing.T) {
	h, mgr, disp := newServer(t)

	_, out := do(t, h, http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	token := out["sessionToken"].(string)
	base := "/api/v1/sessions/" + token

	code, first := do(t, h, http.MethodPost, base+"/assets/fqdn", `{"name":"www.example.com"}`)
	if code != http.StatusOK || first["entityID"] == nil {
		t.Fatalf("adding an asset gave %d %v", code, first)
	}
	if _, again := do(t, h, http.MethodPost, base+"/assets/fqdn", `{"name":"www.example.com"}`); again["entityID"] !=
		first["entityID"] {
		t.Errorf("adding the same asset again gave entity %v, want %v", again["entityID"], first["entityID"])
	}
	if code, _ := do(t, h, http.MethodPost, base+"/assets/fqdn", `"www.example.com"`); code != http.StatusBadRequest {
		t.Errorf("an asset that is not an object gave %d", code)
	}

	code, out = do(t, h, http.MethodPost, base+"/assets/fqdn:bulk",
		`{"items":[{"name":"a.example.com"},{"name":"b.example.com"},"bad"]}`)
	// the item that is not an asset is counted as failed
	if code != http.StatusOK || out["ingested"] != float64(2) || out["stored"] != float64(2) ||
		out["failed"] != float64(1) {
		t.Errorf("a bulk add gave %d %v", code, out)
	}
	if code, _ := do(t, h, http.MethodPost, base+"/assets/fqdn:bulk", `{"items":[]}`); code != http.StatusBadRequest {
		t.Errorf("an empty bulk add gave %d", code)
	}
	if n := len(disp.Events()); n != 4 {
		t.Errorf("%d events were dispatched, want 4", n)
	}

	id, _ := uuid.Parse(token)
	mgr.GetSession(id).Scope().AddDomain("example.com")
	if code, out := do(t, h, http.MethodGet, base+"/scope/fqdn", ""); code != http.StatusOK ||
		len(out["data"].([]any)) != 1 {
		t.Errorf("the FQDN scope gave %d %v", code, out)
	}
	if code, _ := do(t, h, http.MethodGet, base+"/scope/netblock", ""); code != http.StatusNotFound {
		t.Errorf("an empty scope gave %d", code)
	}
}

// A request body larger than the limit is refused rather than read into
// memory.
func TestRequestBodyLimit(t *testing.T) {
	h, _, _ := newServer(t)

	_, out := do(t, h, http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	base := "/api/v1/sessions/" + out["sessionToken"].(string)

	big := `{"items":["` + strings.Repeat("x", maxRequestBody) + `"]}`
	if code, _ := do(t, h, http.MethodPost, base+"/assets/fqdn:bulk", big); code != http.StatusBadRequest {
		t.Errorf("an oversized body gave %d", code)
	}
}

// The log stream relays what the session publishes, and refuses an unknown
// session.
func TestLogStream(t *testing.T) {
	h, mgr, _ := newServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	_, out := do(t, h, http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	token := out["sessionToken"].(string)
	id, _ := uuid.Parse(token)

	ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/"
	if _, resp, err := websocket.DefaultDialer.Dial(ws+uuid.NewString()+"/ws/logs", nil); err == nil ||
		resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown session's log stream was opened (%v)", err)
	}

	conn, _, err := websocket.DefaultDialer.Dial(ws+token+"/ws/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// the handler subscribes after the upgrade; publish until the line arrives
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				mgr.GetSession(id).PubSub().Publish("engine log line")
			}
		}
	}()
	_, msg, err := conn.ReadMessage()
	if err != nil || string(msg) != "engine log line" {
		t.Errorf("received %q, %v", msg, err)
	}
}

// A client that leaves gets its close frame answered, and the lines logged
// after that are not kept for it.
func TestLogStreamEndsWithItsClient(t *testing.T) {
	h, mgr, _ := newServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	_, out := do(t, h, http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	token := out["sessionToken"].(string)
	id, _ := uuid.Parse(token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/sessions/"+
		token+"/ws/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("the close frame was answered with %v", err)
	}

	// more lines than a subscriber's buffer holds; reading them all here
	// means that each was offered to every subscriber
	const lines = 400
	before := runtime.NumGoroutine()
	ps := mgr.GetSession(id).PubSub()
	ch := ps.Subscribe()
	defer ps.Unsubscribe(ch)
	for range lines {
		ps.Publish("engine log line")
	}
	timeout := time.After(10 * time.Second)
	for i := range lines {
		select {
		case <-ch:
		case <-timeout:
			t.Fatalf("received %d of %d lines", i, lines)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+lines/4; {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines hold lines for a client that left", runtime.NumGoroutine()-before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Without credentials the engine answers only clients on its own host that
// address it by a local name, and never a request a web page could send
// another origin: one with an Origin, or a body not declared as JSON.
func TestAccessWithoutCredentials(t *testing.T) {
	h, _, _ := newServer(t)
	const list = "/api/v1/sessions/list"

	// no other host finds the port open; the requests below from one are
	// refused all the same, should one arrive
	if got := newAccess().address(); got != "127.0.0.1:4000" {
		t.Errorf("the engine listens on %q", got)
	}
	if code, _ := send(t, h, localRequest(http.MethodGet, list, "")); code != http.StatusOK {
		t.Errorf("a local client was answered %d", code)
	}

	remote := localRequest(http.MethodGet, list, "")
	remote.RemoteAddr = "192.0.2.10:50000"
	if code, _ := send(t, h, remote); code != http.StatusForbidden {
		t.Errorf("a client on another host was answered %d", code)
	}
	health := localRequest(http.MethodGet, "/api/v1/health", "")
	health.RemoteAddr = "192.0.2.10:50000"
	if code, _ := send(t, h, health); code != http.StatusOK {
		t.Errorf("the health check of a client on another host was answered %d", code)
	}

	rebound := localRequest(http.MethodGet, list, "")
	rebound.Host = "engine.example.com:4000"
	if code, _ := send(t, h, rebound); code != http.StatusForbidden {
		t.Errorf("a local client using another host name was answered %d", code)
	}

	page := localRequest(http.MethodGet, list, "")
	page.Header.Set("Origin", "https://www.example.com")
	if code, _ := send(t, h, page); code != http.StatusForbidden {
		t.Errorf("a request from another origin was answered %d", code)
	}

	form := localRequest(http.MethodPost, "/api/v1/sessions", `{"scope":{"domains":["example.com"]}}`)
	form.Header.Set("Content-Type", "text/plain")
	if code, _ := send(t, h, form); code != http.StatusUnsupportedMediaType {
		t.Errorf("a body not declared as JSON was answered %d", code)
	}
}

// With credentials the engine answers any host, and only requests that carry
// them. This engine was told the network between the hosts is private.
func TestAccessWithCredentials(t *testing.T) {
	t.Setenv("AMASS_ENGINE_USER", "amass")
	t.Setenv("AMASS_ENGINE_PASSWORD", "example-password")
	t.Setenv("AMASS_ENGINE_ALLOW_HTTP", "true")
	h, _, _ := newServer(t)
	const list = "/api/v1/sessions/list"

	for _, tc := range []struct {
		name, remote, user, pass string
		want                     int
	}{
		{"a local client without credentials", "127.0.0.1:50000", "", "", http.StatusUnauthorized},
		{"a remote client without credentials", "192.0.2.10:50000", "", "", http.StatusUnauthorized},
		{"a remote client with a wrong password", "192.0.2.10:50000", "amass", "wrong", http.StatusUnauthorized},
		{"a remote client with a wrong user", "192.0.2.10:50000", "other", "example-password", http.StatusUnauthorized},
		{"a remote client with the credentials", "192.0.2.10:50000", "amass", "example-password", http.StatusOK},
	} {
		req := localRequest(http.MethodGet, list, "")
		req.RemoteAddr, req.Host = tc.remote, "engine.example.com:4000"
		if tc.user != "" {
			req.SetBasicAuth(tc.user, tc.pass)
		}
		if code, _ := send(t, h, req); code != tc.want {
			t.Errorf("%s was answered %d, want %d", tc.name, code, tc.want)
		}
	}

	health := localRequest(http.MethodGet, "/api/v1/health", "")
	health.RemoteAddr = "192.0.2.10:50000"
	if code, _ := send(t, h, health); code != http.StatusOK {
		t.Errorf("the health check without credentials was answered %d", code)
	}
}

// The engine's password is in every request, so with credentials and no
// certificate the engine answers its own host only: a client on another
// host is refused before its credentials are looked at, unless the engine
// was told the network is private or serves HTTPS.
func TestPlainHTTPFromAnotherHost(t *testing.T) {
	const list = "/api/v1/sessions/list"
	for _, tc := range []struct {
		name        string
		env         map[string]string
		mode        string
		local, away int
	}{
		{"no certificate", nil, "on this host only", http.StatusOK, http.StatusForbidden},
		{"a private network", map[string]string{"AMASS_ENGINE_ALLOW_HTTP": "true"}, "over plain HTTP",
			http.StatusOK, http.StatusOK},
		{"a certificate", map[string]string{"AMASS_ENGINE_TLS_CERT": "engine.pem", "AMASS_ENGINE_TLS_KEY": "engine.key"},
			"over HTTPS", http.StatusOK, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AMASS_ENGINE_USER", "amass")
			t.Setenv("AMASS_ENGINE_PASSWORD", "example-password")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			h, _, _ := newServer(t)
			if got := newAccess().address(); (got == "127.0.0.1:4000") != (tc.away == http.StatusForbidden) {
				t.Errorf("the engine listens on %q", got)
			}
			if got := newAccess().mode(); !strings.Contains(got, tc.mode) {
				t.Errorf("the engine says it answers %q, want it to say %q", got, tc.mode)
			}
			for remote, want := range map[string]int{"127.0.0.1:50000": tc.local, "192.0.2.10:50000": tc.away} {
				req := localRequest(http.MethodGet, list, "")
				req.RemoteAddr, req.Host = remote, "engine.example.com:4000"
				req.SetBasicAuth("amass", "example-password")
				if code, _ := send(t, h, req); code != want {
					t.Errorf("a client at %s was answered %d, want %d", remote, code, want)
				}
			}
		})
	}
}
