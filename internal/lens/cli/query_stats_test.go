// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"

	dbt "github.com/owasp-amass/asset-db/types"
)

// The report marks a large table read whole more often than by an index,
// lists the least used indexes with their sizes, and the slowest queries
// when they are recorded, or why they are not.
func TestQueryStatsText(t *testing.T) {
	s := &dbt.QueryStats{
		Tables: []dbt.TableStats{
			{Name: "entity", Rows: 250000, SeqScans: 900, SeqRowsRead: 225000000, IndexScans: 40},
			{Name: "fqdn", Rows: 473, SeqScans: 12411, SeqRowsRead: 1323462, IndexScans: 5394},
			{Name: "edge", Rows: 14992, SeqScans: 1, SeqRowsRead: 14994, IndexScans: 0},
		},
		Indexes:  []dbt.IndexStats{{Table: "url", Name: "trgm_url_raw_url", Scans: 0, Bytes: 1253376}},
		Recorded: true,
		Statements: []dbt.StatementStats{{Query: "SELECT entity_id\n  FROM public.entity WHERE updated_at >= $1",
			Calls: 12, TotalMS: 840.5, MeanMS: 70.04, Rows: 9000}},
	}
	text := QueryStatsText(s)
	for _, want := range []string{
		"entity: 250000 rows; 900 whole-table scans read 225000000 rows; 40 index scans  (read whole more",
		"url.trgm_url_raw_url: 0 scans, 1.2 MB",
		"1. 840.5 ms in 12 calls (70.04 ms each, 9000 rows): SELECT entity_id FROM public.entity WHERE",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	// a small table read whole is not marked: that is Postgres's choice
	if strings.Contains(text, "fqdn: 473 rows; 12411 whole-table scans read 1323462 rows; 5394 index scans  (") {
		t.Errorf("a small table is marked:\n%s", text)
	}

	// nor is a large table read whole once, as by a migration's new index
	if strings.Contains(text, "edge: 14992 rows; 1 whole-table scans read 14994 rows; 0 index scans  (") {
		t.Errorf("a table read whole once is marked:\n%s", text)
	}

	s.Recorded, s.Statements, s.NotRecorded = false, nil, "pg_stat_statements is not loaded"
	if text := QueryStatsText(s); !strings.Contains(text, "not recorded: pg_stat_statements is not loaded") {
		t.Errorf("unrecorded queries:\n%s", text)
	}
}
