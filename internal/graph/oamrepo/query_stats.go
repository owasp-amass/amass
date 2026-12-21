// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
)

// QueryStats implements graph.StatsReader: only a Postgres store keeps the
// statistics.
func (a Adapter) QueryStats(ctx context.Context, statements int) (*dbt.QueryStats, error) {
	r, ok := a.Repo.(repository.StatsReader)
	if !ok {
		return nil, graph.ErrUnsupported
	}
	return r.QueryStats(ctx, statements)
}
