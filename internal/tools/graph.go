// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/owasp-amass/amass/v6/config"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/neo4j"
	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

// OpenGraphDatabase opens the configuration's primary database, the local one
// when it names none.
func OpenGraphDatabase(cfg *config.Config) (repository.Repository, error) {
	// Add the local database settings to the configuration
	cfg.GraphDBs = append(cfg.GraphDBs, cfg.LocalDatabaseSettings(cfg.GraphDBs))

	for _, db := range cfg.GraphDBs {
		if !db.Primary {
			continue
		}
		switch db.System {
		case "local":
			return NewGraph(db.System, filepath.Join(config.OutputDirectory(cfg.Dir), "asset.db"), db.Options)
		case "postgres":
			return NewGraph(db.System, db.PostgresDSN(), db.Options)
		default:
			return NewGraph(db.System, db.URL, db.Options)
		}
	}
	return nil, errors.New("the configuration names no primary Asset Database")
}

// NewGraph opens the database of a system (local, postgres or bolt) at path.
func NewGraph(system, path string, options string) (repository.Repository, error) {
	dbtypes := map[string]string{"local": sqlite3.SQLite, "postgres": postgres.Postgres, "bolt": neo4j.Neo4j}
	dbtype, ok := dbtypes[system]
	if !ok {
		return nil, fmt.Errorf("the Asset Database cannot be a %q database", system)
	}

	store, err := assetdb.New(dbtype, path)
	if err != nil {
		return nil, fmt.Errorf("the Asset Database could not be opened: %w", err)
	}
	return store, nil
}
