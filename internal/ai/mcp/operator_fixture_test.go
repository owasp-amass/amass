// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
