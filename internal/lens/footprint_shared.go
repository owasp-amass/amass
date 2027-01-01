// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// sharedFootprint is a finished footprint walk, for the other lenses of one
// request that walk the same way from the same roots.
type sharedFootprint struct {
	owned  map[string]graph.Asset
	order  []string
	parent map[string]string
	via    map[string]graph.Relation
	// reads, urls and addresses are what the walk added to its report
	reads, urls, addresses int
}

// controlledFootprint returns the assets the roots control, and their order
// (walkFootprint). A dozen lenses start from the same footprint, so on a
// cached graph the first one's walk is kept for the rest. A walk that a
// limit may cut short is made for its own run alone.
func (w *lensWalker) controlledFootprint(roots []graph.Asset) (map[string]graph.Asset, []string, error) {
	// the domains admitted for an organization among the roots are its own
	roots = append(roots[:len(roots):len(roots)], w.admittedRoots(roots)...)
	if w.maxAssets > 0 || w.maxReads > 0 {
		owned, order, err := w.walkFootprint(roots)
		if err == nil {
			w.orderIndex(order)
		}
		return owned, order, err
	}

	before, parent, via := *w.report, w.parent, w.via
	shared, err := graph.Remembered(w.ctx, w.graph, w.footprintKey(roots), func() (sharedFootprint, bool, error) {
		// how each asset was reached is recorded for the lens that cites it,
		// whichever lens walks first
		w.parent, w.via = map[string]string{}, map[string]graph.Relation{}
		owned, order, err := w.walkFootprint(roots)
		return sharedFootprint{owned: maps.Clone(owned), order: slices.Clone(order), parent: w.parent, via: w.via,
			reads: w.report.Reads - before.Reads, urls: w.report.SkippedURLs - before.SkippedURLs,
			addresses: w.report.SummarizedAddresses - before.SummarizedAddresses}, !w.report.Truncated, err
	})
	w.parent, w.via = parent, via
	if err != nil {
		return nil, nil, err
	}

	// the lens may add to what it is given, so each has its own copy
	owned, order := maps.Clone(shared.owned), slices.Clone(shared.order)
	w.footprint = owned
	maps.Copy(w.assets, owned)
	if w.parent != nil {
		maps.Copy(w.parent, shared.parent)
		maps.Copy(w.via, shared.via)
	}
	w.report.Reads = before.Reads + shared.reads
	w.report.SkippedURLs = before.SkippedURLs + shared.urls
	w.report.SummarizedAddresses = before.SummarizedAddresses + shared.addresses
	w.orderIndex(order)
	return owned, order, nil
}

// footprintKey names a walk by its roots and by every setting that changes
// where it goes.
func (w *lensWalker) footprintKey(roots []graph.Asset) string {
	var ids []string
	for _, r := range roots {
		ids = append(ids, r.ID)
	}
	// nil admits or expands every type, which an empty set does not
	types := func(set map[string]bool) string {
		if set == nil {
			return "*"
		}
		return strings.Join(slices.Sorted(maps.Keys(set)), ",")
	}
	return fmt.Sprintf("footprint %s|%s|%s|%s|%t|%t", strings.Join(ids, ","), types(w.admitOnly), types(w.expand),
		types(w.stopAt), w.summarizeBareAddrs, w.skipHostedURLs)
}
