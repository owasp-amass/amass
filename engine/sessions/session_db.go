// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"errors"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/neo4j"
	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

func (s *Session) setupDB() error {
	if err := s.selectDBMS(); err != nil {
		return err
	}
	return nil
}

func (s *Session) selectDBMS() error {
	var err error
	if s.dsn, s.dbtype, err = primaryDSN(s.cfg); err != nil {
		return err
	}
	// Initialize the database store
	store, err := assetdb.New(s.dbtype, s.dsn)
	if err != nil {
		return errors.New("failed to initialize database store: " + err.Error())
	}
	// The database records the first sighting of an asset, edge or tag in
	// this enumeration, and may skip repeats with nothing new: last-seen
	// times stay exact relative to the session's start.
	if seen, ok := store.(repository.SeenSince); ok {
		seen.SetSeenSince(s.start)
	}
	if runs, ok := store.(repository.RunRecorder); ok {
		s.runs = runs
	}
	// Organizations the engine stored under an earlier name normalization
	// are brought up to the current one before collection starts, so its
	// name lookups find them.
	if n, err := amassdb.NormalizeOrganizationNames(s.ctx, store); err != nil {
		s.log.Warn("organization names were not normalized", slog.String("error", err.Error()))
	} else if n > 0 {
		s.log.Info("organization names normalized", slog.Int("organizations", n))
	}

	s.db, s.dbstats = withDBStats(store)
	return nil
}

// primaryDSN returns the connection string and system of the configuration's
// primary database, a local SQLite database when it names none.
func primaryDSN(cfg *config.Config) (dsn, dbtype string, err error) {
	// If no graph databases are specified, use a default SQLite database.
	if cfg.GraphDBs == nil {
		cfg.GraphDBs = []*config.Database{
			{
				Primary: true,
				System:  "sqlite",
			},
		}
	}
	// Iterate over the GraphDBs specified in the configuration.
	// The goal is to determine the primary database's connection details.
	for _, db := range cfg.GraphDBs {
		if db.Primary {
			// Convert the database system name to lowercase for consistent comparison.
			db.System = strings.ToLower(db.System)

			switch db.System {
			case "postgres":
				// Construct the connection string for a Postgres database.
				dsn = db.PostgresDSN()
				dbtype = postgres.Postgres
			case "sqlite":
				fallthrough
			case "sqlite3":
				// Define the connection path for an SQLite database.
				dsn = filepath.Join(config.OutputDirectory(cfg.Dir), "asset.db")
				dbtype = sqlite3.SQLite
			case "neo4j":
				fallthrough
			case "neo4+s":
				fallthrough
			case "neo4j+sec":
				fallthrough
			case "bolt":
				fallthrough
			case "bolt+s":
				fallthrough
			case "bolt+sec":
				dsn = db.URL
				dbtype = neo4j.Neo4j
			}
			// Break the loop once the primary database is found.
			break
		}
	}
	// Check if a valid database connection string was generated.
	if dsn == "" || dbtype == "" {
		return "", "", errors.New("no primary database specified in the configuration")
	}
	return dsn, dbtype, nil
}
