// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/graph"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
)

// queryStatsStatements is how many of the slowest queries query_stats lists.
const queryStatsStatements = 20

// statsTools declares query_stats, the operator's check that the database's
// indexes serve the queries made of it, as amass db query-stats does.
func (t *operatorTools) statsTools() {
	op := t.op
	t.add(ToolQueryStats, "Database query statistics",
		"To check that the database's indexes serve the queries made of it: each table's whole-table and index "+
			"scans, the least used indexes, and, where Postgres records them, the queries that took the most "+
			"time, their values made parameters. A small table is read whole by choice.",
		obj(nil, map[string]any{}), readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, _ json.RawMessage) (*mcp.CallToolResult, error) {
			stats, err := op.Graph.QueryStats(ctx, queryStatsStatements)
			if errors.Is(err, graph.ErrUnsupported) {
				return nil, errors.New("this database keeps no query statistics (only Postgres does)")
			}
			if err != nil {
				return nil, err
			}
			return jsonResult(map[string]any{"summary": lenscli.QueryStatsText(stats), "stats": stats}), nil
		})
}
