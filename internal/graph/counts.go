// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import "context"

// Counter counts what the database holds in one read: the assets of each
// Open Asset Model type, keyed by the type's name ("FQDN"), and the
// relations with each label, in lower case. A type or label with none is
// absent.
type Counter interface {
	CountAssetsByType(ctx context.Context) (map[string]int64, error)
	CountRelationsByLabel(ctx context.Context) (map[string]int64, error)
}

// CountAssetsByType passes the count to the inner graph, uncached: counts
// change while an enumeration runs.
func (c *cachedGraph) CountAssetsByType(ctx context.Context) (map[string]int64, error) {
	if n, ok := c.inner.(Counter); ok {
		return n.CountAssetsByType(ctx)
	}
	return nil, ErrUnsupported
}

// CountRelationsByLabel passes the count to the inner graph, uncached.
func (c *cachedGraph) CountRelationsByLabel(ctx context.Context) (map[string]int64, error) {
	if n, ok := c.inner.(Counter); ok {
		return n.CountRelationsByLabel(ctx)
	}
	return nil, ErrUnsupported
}
