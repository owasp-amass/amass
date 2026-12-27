// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/registry"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// sqliteConfig is an enumeration of example.com on a SQLite database in a
// directory of the test's own.
func sqliteConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.NewConfig()
	cfg.Dir = t.TempDir()
	cfg.Scope = &config.Scope{Domains: []string{"example.com"}}
	cfg.Resolvers = []string{"192.0.2.53"}
	return cfg
}

// The manager creates a session with its database, backlog, pipelines,
// scope and temporary directory, keeps it, and on cancel ends it and
// removes what it made.
func TestManagerCreatesAndEndsASession(t *testing.T) {
	mgr := NewManager(quietLog(), registry.NewRegistry(quietLog())).(*manager)
	cfg := sqliteConfig(t)

	s, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := s.(*Session)
	if !ok {
		t.Fatalf("the session is a %T", s)
	}
	if s.DB() == nil || s.Backlog() == nil || len(s.Pipelines()) == 0 || s.CIDRanger() == nil {
		t.Fatal("the session is missing its database, backlog, pipelines or ranges")
	}
	if !strings.HasSuffix(sess.dsn, "asset.db") || !strings.HasPrefix(sess.dsn, cfg.Dir) {
		t.Errorf("the database = %q, want asset.db in %s", sess.dsn, cfg.Dir)
	}
	if _, conf := s.Scope().IsAssetInScope(&oamdns.FQDN{Name: "www.example.com"}, 0); conf == 0 {
		t.Error("the scope does not hold the configured domain")
	}
	dir := s.TmpDir()
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || filepath.Dir(dir) != config.OutputDirectory(cfg.Dir) {
		t.Fatalf("the temporary directory %q: %v; want it in %s", dir, err, cfg.Dir)
	}
	if mgr.NumOfSessions() != 1 || mgr.GetSession(s.ID()) != s || len(mgr.GetSessions()) != 1 {
		t.Error("the manager does not hold the session")
	}
	if s.Done() {
		t.Fatal("a new session is done")
	}

	mgr.CancelSession(s.ID())
	if !s.Done() {
		t.Error("a cancelled session is not done")
	}
	if mgr.NumOfSessions() != 0 || mgr.GetSession(s.ID()) != nil {
		t.Error("the manager still holds the ended session")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the temporary directory was left behind: %v", err)
	}
	// ending it again does nothing
	mgr.CancelSession(s.ID())
	s.Kill()
}

// A configuration without a scope makes no session, and the manager does
// not keep a session that is nil or has ended.
func TestSessionsThatAreRefused(t *testing.T) {
	mgr := NewManager(quietLog(), registry.NewRegistry(quietLog())).(*manager)
	cfg := sqliteConfig(t)
	cfg.Scope = nil
	if s, err := mgr.NewSession(cfg); err == nil || s != nil {
		t.Errorf("a configuration without a scope made %v", s)
	}

	if err := mgr.AddSession(nil); err == nil {
		t.Error("a nil session was added")
	}
	ended := &Session{done: make(chan struct{})}
	close(ended.done)
	if err := mgr.AddSession(ended); err == nil {
		t.Error("an ended session was added")
	}
	if mgr.NumOfSessions() != 0 {
		t.Errorf("the manager holds %d sessions", mgr.NumOfSessions())
	}
}

// The primary database's connection string comes from its system: a local
// SQLite file when none is named, and an error when none is primary or the
// system is not known.
func TestPrimaryDSN(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		dbs     []*config.Database
		dsn     string
		wantErr bool
	}{
		{"none named", nil, filepath.Join(config.OutputDirectory(dir), "asset.db"), false},
		{"sqlite3", []*config.Database{{Primary: true, System: "SQLite3"}},
			filepath.Join(config.OutputDirectory(dir), "asset.db"), false},
		{"postgres", []*config.Database{{Primary: true, System: "postgres", Username: "amass", Password: "pw",
			Host: "db.example.com", Port: "5432", DBName: "assets"}},
			"postgres://amass:pw@db.example.com:5432/assets?sslmode=prefer", false},
		{"bolt", []*config.Database{{Primary: true, System: "bolt", URL: "bolt://graph.example.com:7687"}},
			"bolt://graph.example.com:7687", false},
		{"no primary", []*config.Database{{System: "postgres"}}, "", true},
		{"unknown system", []*config.Database{{Primary: true, System: "dbase"}}, "", true},
	} {
		cfg := config.NewConfig()
		cfg.Dir = dir
		cfg.GraphDBs = tc.dbs
		dsn, dbtype, err := primaryDSN(cfg)
		if (err != nil) != tc.wantErr || dsn != tc.dsn || (err == nil && dbtype == "") {
			t.Errorf("%s: dsn %q, type %q, error %v; want %q", tc.name, dsn, dbtype, err, tc.dsn)
		}
	}
}

// A client's configuration names no directory, so the session's local database
// goes where the engine was told to keep its files.
func TestSessionsUseTheEnginesDirectory(t *testing.T) {
	dir := t.TempDir()
	SetDataDir(dir)
	t.Cleanup(func() { dataDir.Store(nil) })

	cfg := sqliteConfig(t)
	cfg.Dir = ""
	mgr := NewManager(quietLog(), registry.NewRegistry(quietLog())).(*manager)
	s, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.CancelSession(s.ID()) })

	if got := s.(*Session).LocalData(); got != dir {
		t.Errorf("the database is in %q, want %q", got, dir)
	}
	if got := filepath.Dir(s.TmpDir()); got != dir {
		t.Errorf("the temporary directory is in %q, want %q", got, dir)
	}
}
