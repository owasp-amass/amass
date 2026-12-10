// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	oam "github.com/owasp-amass/open-asset-model"
)

// repoCounter is asset-db's repository.Counter, declared here by its
// methods so a repository without it (Neo4j) still builds; the graph then
// counts nothing.
type repoCounter interface {
	CountEntitiesByType(ctx context.Context) (map[string]int64, error)
	CountEdgesByLabel(ctx context.Context) (map[string]int64, error)
}

var _ graph.Counter = Adapter{}

// CountAssetsByType implements graph.Counter: the repository keys types in
// lower case, and they are given by their Open Asset Model names.
func (a Adapter) CountAssetsByType(ctx context.Context) (map[string]int64, error) {
	c, ok := a.Repo.(repoCounter)
	if !ok {
		return nil, graph.ErrUnsupported
	}
	stored, err := c.CountEntitiesByType(ctx)
	if err != nil {
		return nil, err
	}

	names := make(map[string]string, len(oam.AssetList))
	for _, t := range oam.AssetList {
		names[strings.ToLower(string(t))] = string(t)
	}
	out := make(map[string]int64, len(stored))
	for k, n := range stored {
		name, ok := names[strings.ToLower(k)]
		if !ok {
			name = k
		}
		out[name] += n
	}
	return out, nil
}

// CountRelationsByLabel implements graph.Counter.
func (a Adapter) CountRelationsByLabel(ctx context.Context) (map[string]int64, error) {
	c, ok := a.Repo.(repoCounter)
	if !ok {
		return nil, graph.ErrUnsupported
	}
	stored, err := c.CountEdgesByLabel(ctx)
	if err != nil {
		return nil, err
	}

	out := make(map[string]int64, len(stored))
	for k, n := range stored {
		out[strings.ToLower(k)] += n
	}
	return out, nil
}
