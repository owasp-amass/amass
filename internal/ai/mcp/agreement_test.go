// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// agreementNames are the names stored under the domain the three
// interfaces are asked about.
var agreementNames = []string{"mail.acme.example", "vpn.acme.example", "www.acme.example"}

// seedAgreement stores a domain and the names under it in a database file
// of its own, as an enumeration's DNS collection stores them.
func seedAgreement(t *testing.T, path string) {
	t.Helper()
	repo, err := assetdb.New(sqlite3.SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	ctx := context.Background()
	store := func(a oam.Asset) *dbt.Entity {
		e, err := repo.CreateAsset(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	apex := store(&oamdns.FQDN{Name: "acme.example"})
	for _, name := range agreementNames {
		edge, err := repo.CreateEdge(ctx, &dbt.Edge{FromEntity: apex, ToEntity: store(&oamdns.FQDN{Name: name}),
			Relation: &oamgen.SimpleRelation{Name: "node"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateEdgeProperty(ctx, edge, &oamgen.SourceProperty{DataSource: "DNS", Confidence: 100}); err != nil {
			t.Fatal(err)
		}
	}
}

// One database, asked the same question through the command line, the MCP
// server and the explorer, gives the same names: amass lens subdomains,
// the investigate tool's subdomains answer, and the domain's neighbours in
// the explorer. A change that makes one interface read the database
// differently from the others fails here.
func TestInterfacesAgree(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "asset.db")
	seedAgreement(t, path)

	// the command line, on the database in its -dir
	var out, errout bytes.Buffer
	if err := lenscli.RunLens(nil, &out, &errout, []string{"subdomains", "-d", "acme.example", "-dir", dir,
		"-journal", filepath.Join(dir, "review.jsonl"), "-format", "json"}); err != nil {
		t.Fatalf("amass lens subdomains: %v\n%s", err, errout.String())
	}
	var report struct {
		Names []struct {
			Name string `json:"name"`
		} `json:"names"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	var cli []string
	for _, n := range report.Names {
		if n.Name != "acme.example" {
			cli = append(cli, n.Name)
		}
	}
	sort.Strings(cli)
	if strings.Join(cli, " ") != strings.Join(agreementNames, " ") {
		t.Fatalf("amass lens subdomains lists %v, want %v", cli, agreementNames)
	}

	// the MCP server and the explorer, on the same file
	repo, err := assetdb.New(sqlite3.SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	runner := agreementRunner(repo)

	answer := exchange(t, Server{Runner: runner}, initRequest, initializedNote,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"investigate","arguments":`+
			`{"subject":{"type":"FQDN","field":"name","value":"acme.example"},"answer":"subdomains"}}}`)
	if strings.Contains(answer, `"isError":true`) {
		t.Fatalf("investigate failed: %s", answer)
	}
	for _, name := range cli {
		if !strings.Contains(answer, name) {
			t.Errorf("the investigate tool's subdomains answer lacks %s, which amass lens subdomains lists", name)
		}
	}

	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Runner: runner}
	link, err := links.New("acme.example", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimPrefix(link, links.BaseURL)
	get := func(request string, into any) {
		t.Helper()
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"/api/"+request, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("explorer %s = %d %s", request, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			t.Fatalf("explorer %s: %v", request, err)
		}
	}
	var start struct {
		ID    string `json:"id"`
		Type  string `json:"type"`
		Label string `json:"label"`
	}
	get("start", &start)
	if start.Type != "FQDN" || start.Label != "acme.example" {
		t.Fatalf("the explorer starts at %+v, not at the domain", start)
	}
	var near struct {
		Nodes []struct {
			Type  string `json:"type"`
			Label string `json:"label"`
		} `json:"nodes"`
	}
	get("neighbors?id="+url.QueryEscape(start.ID)+"&limit=50", &near)
	var drawn []string
	for _, n := range near.Nodes {
		if n.Type == "FQDN" {
			drawn = append(drawn, n.Label)
		}
	}
	sort.Strings(drawn)
	if strings.Join(drawn, " ") != strings.Join(cli, " ") {
		t.Errorf("the explorer draws %v around the domain; amass lens subdomains lists %v", drawn, cli)
	}

	// the MCP graph tools read the same asset the explorer starts at
	asset := exchange(t, Server{Runner: runner}, initRequest, initializedNote,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_asset","arguments":{"id":"`+start.ID+`"}}}`)
	if !strings.Contains(asset, "acme.example") || strings.Contains(asset, `"isError":true`) {
		t.Errorf("get_asset of the explorer's start: %s", asset)
	}
}

// agreementRunner reads the database as the servers do.
func agreementRunner(repo repository.Repository) ai.ToolRunner {
	return ai.ToolRunner{Graph: oamrepo.New(repo, nil), Limits: graph.DefaultLimits(), Catalog: oamrepo.Catalog{}}
}
