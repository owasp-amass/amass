// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	client "github.com/owasp-amass/amass/v6/engine/api/client/v1"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/lens"
	oam "github.com/owasp-amass/open-asset-model"
)

// lookupEngine is an engine whose sessions finish their work as soon as
// they are given an asset.
type lookupEngine struct {
	mu       sync.Mutex
	configs  []*config.Config
	seeded   []oam.Asset
	sessions map[uuid.UUID]*et.SessionStats
	ended    int
}

func (f *lookupEngine) NewSession(_ context.Context, cfg *config.Config) (*client.CreateSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.New()
	f.configs = append(f.configs, cfg)
	f.sessions[id] = &et.SessionStats{}
	return &client.CreateSessionResponse{SessionToken: id.String(), JobID: id.String()}, nil
}

func (f *lookupEngine) CreateAsset(_ context.Context, token uuid.UUID, a oam.Asset) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seeded = append(f.seeded, a)
	f.sessions[token].WorkItemsCompleted, f.sessions[token].WorkItemsTotal = 1, 1
	return "1", nil
}

func (f *lookupEngine) SessionStats(_ context.Context, token uuid.UUID) (*et.SessionStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[token]
	return &et.SessionStats{WorkItemsCompleted: s.WorkItemsCompleted, WorkItemsTotal: s.WorkItemsTotal}, nil
}

func (f *lookupEngine) TerminateSession(context.Context, uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended++
	return nil
}

func (f *lookupEngine) SessionWorkers(context.Context, uuid.UUID) ([]et.WorkerStats, error) {
	return nil, nil
}

func (f *lookupEngine) SessionScope(context.Context, uuid.UUID, oam.AssetType) ([]oam.Asset, error) {
	return nil, nil
}

func (f *lookupEngine) SessionStanding(context.Context, uuid.UUID, string) (*et.StandingReport, error) {
	return nil, nil
}

func (f *lookupEngine) ListSessions(context.Context) ([]uuid.UUID, error) { return nil, nil }

// The explorer asks the engine for an asset's missing registration only
// through a link the operator's connection drew, posted as JSON; the
// engine looks up what the asset's details name as missing.
func TestExploreLooksUpAnOwner(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"nb": {ID: "nb", Type: "Netblock", Key: "198.51.100.0/24", Content: map[string]any{"cidr": "198.51.100.0/24"}},
	}}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090",
		Runner: ai.ToolRunner{Graph: g, Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	readOnly, err := links.New("nb", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := links.newLink("nb", ViewExplore, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	post := func(link, method, ctype, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, strings.TrimPrefix(link, links.BaseURL)+"/api/lookup",
			strings.NewReader(body))
		req.Host = "127.0.0.1:18090"
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		links.ServeHTTP(rec, req)
		return rec
	}
	body := `{"id":"nb"}`

	if rec := post(operator, http.MethodPost, "application/json", body); rec.Code != http.StatusForbidden {
		t.Errorf("no operator: lookup = %d %s", rec.Code, rec.Body)
	}
	eng := &lookupEngine{sessions: map[uuid.UUID]*et.SessionStats{}}
	links.Operator = &Operator{Collect: &collect.Manager{Engine: eng,
		Config: func() (*config.Config, error) { return config.NewConfig(), nil }, PollInterval: time.Millisecond}}
	if rec := post(readOnly, http.MethodPost, "application/json", body); rec.Code != http.StatusForbidden {
		t.Errorf("a read-only link looked up: %d %s", rec.Code, rec.Body)
	}
	if rec := post(operator, http.MethodGet, "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("a lookup asked with GET = %d", rec.Code)
	}
	if rec := post(operator, http.MethodPost, "application/x-www-form-urlencoded", body); rec.Code !=
		http.StatusUnsupportedMediaType {
		t.Errorf("a form = %d", rec.Code)
	}
	if len(eng.configs) != 0 {
		t.Fatal("a refused lookup reached the engine")
	}

	rec := post(operator, http.MethodPost, "application/json", body)
	var ans lookupAnswer
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &ans) != nil {
		t.Fatalf("lookup = %d %s", rec.Code, rec.Body)
	}
	if !ans.Lookup.Finished || ans.Lookup.Kind != collect.LookupNetblock || ans.Lookup.Value != "198.51.100.0/24" ||
		ans.Asset.Asset.ID != "nb" || ans.Text == "" {
		t.Errorf("answer = %+v", ans)
	}
	if len(eng.seeded) != 1 || eng.seeded[0].Key() != "198.51.100.0/24" || eng.ended != 1 ||
		!eng.configs[0].OwnerLookup() {
		t.Errorf("the engine was given %v (ended %d)", eng.seeded, eng.ended)
	}
}

// A lookup that finds only a privacy service does not say the asset belongs
// to it.
func TestLookupTextLeavesOutAPrivacyService(t *testing.T) {
	org := func(name string, standIn bool) lens.AssetOwner {
		return lens.AssetOwner{StandIn: standIn, Org: graph.Asset{ID: name, Type: "Organization",
			Content: map[string]any{"name": name}}}
	}
	res := collect.OwnerLookupResult{Value: "acme.example", Finished: true}
	var d explore.AssetDetail
	d.Ownership.Owners = []lens.AssetOwner{org("c/o whoisproxy.example", true)}
	if s := lookupText(res, d); strings.Contains(s, "belongs to c/o") || !strings.Contains(s, "does not say") {
		t.Errorf("text = %q", s)
	}
	d.Ownership.Owners = append(d.Ownership.Owners, org("Acme", false))
	if s := lookupText(res, d); !strings.HasSuffix(s, "it belongs to Acme.") {
		t.Errorf("text = %q", s)
	}
}
