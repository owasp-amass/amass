// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
)

// repoNameReader is asset-db's repository.NameReader, declared here by its
// method so a repository without it (Neo4j) still builds.
type repoNameReader interface {
	NamesUnder(ctx context.Context, domain string, since time.Time, newest int) (dbt.NamesUnder, error)
}

var _ graph.NameReader = Adapter{}

// NamesUnder implements graph.NameReader.
func (a Adapter) NamesUnder(ctx context.Context, domain string, since time.Time,
	newest int) (graph.NamesUnder, error) {
	r, ok := a.Repo.(repoNameReader)
	if !ok {
		return graph.NamesUnder{}, graph.ErrUnsupported
	}

	defer a.Stats.record("NamesUnder", time.Now())
	got, err := r.NamesUnder(ctx, domain, since, newest)
	if err != nil {
		return graph.NamesUnder{}, err
	}
	out := graph.NamesUnder{Total: got.Total, New: got.New}
	for _, n := range got.Newest {
		out.Newest = append(out.Newest, graph.StoredName{ID: n.ID, Name: n.Name, StoredAt: n.StoredAt})
	}
	return out, nil
}
