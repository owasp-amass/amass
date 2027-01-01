// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// A report asked for again is not worked out again while the database is as
// it was, and one asked for after a change tells what is stored now.
func TestReportsAreKeptUntilTheDatabaseChanges(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "kept.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ctx := t.Context()
	apex, err := repo.CreateAsset(ctx, &oamdns.FQDN{Name: "utica.edu"})
	if err != nil {
		t.Fatal(err)
	}
	add := func(name string) {
		t.Helper()
		e, err := repo.CreateAsset(ctx, &oamdns.FQDN{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"}, FromEntity: apex,
			ToEntity: e}); err != nil {
			t.Fatal(err)
		}
	}
	add("www.utica.edu")

	g := oamrepo.Adapter{Repo: repo}
	today := time.Now()
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Now: func() time.Time { return today },
		Journal: &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")},
		Runner:  ai.ToolRunner{Graph: g, Catalog: oamrepo.Catalog{}}}
	report := func() string {
		t.Helper()
		out, err := links.webReport(ctx, vizLink{}, "subdomains", "utica.edu", "")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, table := range out.Tables {
			for _, row := range table.Rows {
				for _, cell := range row.Cells {
					if s, ok := cell.(string); ok && strings.HasSuffix(s, ".utica.edu") {
						names = append(names, s)
					}
				}
			}
		}
		return strings.Join(names, " ")
	}

	first := report()
	if !strings.Contains(first, "www.utica.edu") {
		t.Fatalf("the report names %q", first)
	}
	shared := links.reading(ctx)
	made := 0
	for range 2 {
		root, _, err := links.webRoot(ctx, "utica.edu")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := links.keptReport(ctx, shared, "subdomains", root, "", func() (lens.ReportView, error) {
			made++
			return lens.ReportView{Title: "kept"}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if made != 1 {
		t.Errorf("the report was made %d times", made)
	}
	today = today.AddDate(0, 0, 1)
	root, _, _ := links.webRoot(ctx, "utica.edu")
	if _, err := links.keptReport(ctx, shared, "subdomains", root, "", func() (lens.ReportView, error) {
		made++
		return lens.ReportView{Partial: "time limit"}, nil
	}); err != nil || made != 2 {
		t.Errorf("a report of the day before was given for today's: %v", err)
	}

	add("mail.utica.edu")
	second := report()
	if !strings.Contains(second, "mail.utica.edu") {
		t.Errorf("after a change the report names %q", second)
	}
}
