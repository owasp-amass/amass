// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
)

const (
	// queryStatsStatements is how many of the slowest queries are listed.
	queryStatsStatements = 20
	// largeTable is the size from which a table read whole more often than
	// through an index is marked: Postgres reads a smaller table whole by
	// choice, since that is cheaper than an index.
	largeTable = 10000
	// minWholeReads is how many whole reads a large table needs before
	// they are marked: one or two are a migration building an index or a
	// count since the statistics were reset, not the queries' pattern
	minWholeReads = 10
	// unusedIndexes is how many of the least used indexes are listed.
	unusedIndexes = 15
)

// printQueryStats writes how the database has been read: each table's
// scans, the least used indexes, and the queries that took the most time.
func printQueryStats(ctx context.Context, g graph.Graph, format string, out io.Writer) error {
	r, ok := g.(graph.StatsReader)
	if !ok {
		return errors.New("this database keeps no query statistics (only Postgres does)")
	}
	stats, err := r.QueryStats(ctx, queryStatsStatements)
	if errors.Is(err, graph.ErrUnsupported) {
		return errors.New("this database keeps no query statistics (only Postgres does)")
	}
	if err != nil {
		return err
	}
	if format == "json" {
		return writeJSON(out, stats)
	}
	_, err = io.WriteString(out, QueryStatsText(stats))
	return err
}

// QueryStatsText says how the database has been read, in lines a person
// reads: the tables by the rows read in whole-table scans, the least used
// indexes, and the slowest queries.
func QueryStatsText(s *dbt.QueryStats) string {
	var b strings.Builder
	b.WriteString("Tables, by rows read in whole-table scans:\n")
	for _, t := range s.Tables {
		mark := ""
		if t.Rows >= largeTable && t.SeqScans >= minWholeReads && t.SeqScans > t.IndexScans {
			mark = "  (read whole more often than by an index)"
		}
		fmt.Fprintf(&b, "  %s: %d rows; %d whole-table scans read %d rows; %d index scans%s\n",
			t.Name, t.Rows, t.SeqScans, t.SeqRowsRead, t.IndexScans, mark)
	}
	fmt.Fprintf(&b, "A table under %d rows is read whole by choice: that is cheaper than an index.\n", largeTable)

	b.WriteString("\nLeast used indexes:\n")
	for i, x := range s.Indexes {
		if i == unusedIndexes {
			fmt.Fprintf(&b, "  ... and %d more\n", len(s.Indexes)-unusedIndexes)
			break
		}
		fmt.Fprintf(&b, "  %s.%s: %d scans, %s\n", x.Table, x.Name, x.Scans, byteSize(x.Bytes))
	}

	if !s.Recorded {
		fmt.Fprintf(&b, "\nThe queries' times are not recorded: %s\n", s.NotRecorded)
		return b.String()
	}
	b.WriteString("\nQueries that took the most time:\n")
	for i, q := range s.Statements {
		fmt.Fprintf(&b, "  %d. %.1f ms in %d calls (%.2f ms each, %d rows): %s\n", i+1, q.TotalMS, q.Calls,
			q.MeanMS, q.Rows, strings.Join(strings.Fields(q.Query), " "))
	}
	return b.String()
}

// byteSize says a size in bytes as a person reads it.
func byteSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
