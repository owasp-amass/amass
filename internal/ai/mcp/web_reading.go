// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// webReadingKept is how long what the pages' lenses read stays in memory
// after the last of them.
const webReadingKept = 10 * time.Minute

// webReading keeps what the web interface's lenses read of the database from
// one request to the next: the Dashboard and the Reports page ask for a
// dozen reports of one target, and each goes through the same thousands of
// assets. What has changed in the database since is read anew
// (graph.LastingCache).
type webReading struct {
	mu   sync.Mutex
	kept *graph.LastingCache
	drop *time.Timer
}

// graph returns the graph a request's lenses read.
func (r *webReading) graph(ctx context.Context, g graph.Graph) graph.Graph {
	r.mu.Lock()
	if r.kept == nil {
		r.kept = graph.NewLastingCache(g)
	}
	kept := r.kept
	if r.drop != nil {
		r.drop.Stop()
	}
	r.drop = time.AfterFunc(webReadingKept, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.kept == kept {
			r.kept = nil
		}
	})
	r.mu.Unlock()

	// when the database cannot say what changed, this request has a cache of
	// its own
	shared, _ := kept.Refresh(ctx)
	return shared
}

// reading returns the graph a request's lenses read, shared with the
// requests before it.
func (v *VizLinks) reading(ctx context.Context) graph.Graph {
	return v.read.graph(ctx, v.Runner.Graph)
}

// keptReport returns a report made for the same question since the database
// last changed, or makes it now. A report depends on the day it is made
// (what expires soon, what is stale) and on the domains the review admitted.
// One that a limit cut short is not kept.
func (v *VizLinks) keptReport(ctx context.Context, g graph.Graph, name string, root graph.Asset, other string,
	report func() (lens.ReportView, error)) (lens.ReportView, error) {
	key := strings.Join([]string{"web report", name, root.ID, other, v.now().Format(time.DateOnly), v.admitted()}, "\x00")
	return graph.Remembered(ctx, g, key, func() (lens.ReportView, bool, error) {
		view, err := report()
		return view, view.Partial == "", err
	})
}

// admitted names the domains the review admitted for organizations, which
// the lenses count as theirs.
func (v *VizLinks) admitted() string {
	if v.Journal == nil {
		return ""
	}
	expansions, err := v.Journal.AppliedScopeExpansions()
	if err != nil {
		return "unread " + v.now().String()
	}
	var out []string
	for _, e := range expansions {
		out = append(out, fmt.Sprintf("%s for %s by %s", e.Asset, e.OrgID, e.Reviewer))
	}
	return strings.Join(out, ", ")
}
