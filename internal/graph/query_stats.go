// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"

	dbt "github.com/owasp-amass/asset-db/types"
)

// StatsReader is a graph whose store tells how it has been read: each
// table's scans, each index's use, and the queries that took the most time
// where the store records them (asset-db's repository.StatsReader).
type StatsReader interface {
	QueryStats(ctx context.Context, statements int) (*dbt.QueryStats, error)
}

// QueryStats passes the read to the inner graph, uncached: statistics
// change with every query.
func (c *cachedGraph) QueryStats(ctx context.Context, statements int) (*dbt.QueryStats, error) {
	if r, ok := c.inner.(StatsReader); ok {
		return r.QueryStats(ctx, statements)
	}
	return nil, ErrUnsupported
}
