// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/graph"
	oam "github.com/owasp-amass/open-asset-model"
)

const (
	// webFoundDomains bounds the domains of a scope whose names are
	// counted, webFoundAddresses the addresses read, and webLatest the
	// latest finds listed.
	webFoundDomains   = 50
	webFoundAddresses = 5000
	webLatest         = 6
	// webRootAge is how long a target's asset and organization are used
	// before they are looked up again.
	webRootAge = 10 * time.Minute
)

// webFound is what a running enumeration has stored first so far.
type webFound struct {
	Names     int64 `json:"names"`
	Addresses int   `json:"addresses"`
	// More is set when there may be more addresses than were read.
	More   bool               `json:"more,omitempty"`
	Latest []graph.StoredName `json:"latest"`
}

// webRunFound counts the host names under the domains of a running
// enumeration's scope, and the addresses, first stored since it began.
func (v *VizLinks) webRunFound(ctx context.Context, l vizLink, runID string) (webFound, error) {
	out := webFound{Latest: []graph.StoredName{}}
	run, err := v.liveRun(l, runID)
	if err != nil {
		return out, err
	}
	var domains []string
	assets, _ := v.Operator.Collect.Scope(ctx, run.ID, oam.FQDN)
	for _, a := range assets {
		domains = append(domains, a.Key())
	}
	if reader, ok := v.Runner.Graph.(graph.NameReader); ok {
		for _, d := range topmost(domains, webFoundDomains) {
			names, err := reader.NamesUnder(ctx, d, run.StartedAt, webLatest)
			if err != nil {
				return out, err
			}
			out.Names += names.New
			out.Latest = append(out.Latest, names.Newest...)
		}
	}
	addrs, err := v.Runner.Graph.FindAssets(ctx, string(oam.IPAddress), run.StartedAt, webFoundAddresses)
	if err != nil {
		return out, err
	}
	out.More = len(addrs) == webFoundAddresses
	for _, a := range addrs {
		if !a.CreatedAt.Before(run.StartedAt) {
			out.Addresses++
			out.Latest = append(out.Latest, graph.StoredName{ID: a.ID, Name: graph.AssetLabel(a), StoredAt: a.CreatedAt})
		}
	}
	// what was known before is no find
	out.Latest = slices.DeleteFunc(out.Latest, func(n graph.StoredName) bool { return n.StoredAt.Before(run.StartedAt) })
	slices.SortStableFunc(out.Latest, func(a, b graph.StoredName) int { return b.StoredAt.Compare(a.StoredAt) })
	out.Latest = out.Latest[:min(len(out.Latest), webLatest)]
	return out, nil
}

// topmost leaves out the domains below another one of the list, so that no
// name is counted twice, and keeps at most the given number.
func topmost(domains []string, most int) []string {
	var out []string
	for _, d := range domains {
		if !slices.ContainsFunc(domains, func(o string) bool { return strings.HasSuffix(d, "."+o) }) &&
			!slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out[:min(len(out), most)]
}

// liveRun is a running enumeration, for an operator's link.
func (v *VizLinks) liveRun(l vizLink, id string) (collect.Run, error) {
	if a := v.webAccess(l); !a.Operator {
		return collect.Run{}, errors.New(a.Reason)
	}
	if v.Operator.Collect == nil {
		return collect.Run{}, errors.New("no engine is configured")
	}
	run, ok := v.Operator.Collect.Get(id)
	if !ok {
		return run, errors.New("no such enumeration")
	}
	if run.Finished() {
		return run, errors.New("the enumeration has ended, so its scope is gone")
	}
	return run, nil
}

// webRootOf is a target's asset and the organization it is known to be of.
type webRootOf struct {
	id, org string
	at      time.Time
}

// targetRoot looks a target up, and keeps the answer for a while: the Dashboard asks
// for every target each time it is drawn.
func (v *VizLinks) targetRoot(ctx context.Context, target string) webRootOf {
	v.mu.Lock()
	known, ok := v.roots[target]
	v.mu.Unlock()
	if ok && v.now().Sub(known.at) < webRootAge {
		return known
	}
	found := webRootOf{at: v.now()}
	root, err := resolveSubject(ctx, v.Runner.Graph, target)
	if err != nil {
		return found // not stored yet: asked again the next time
	}
	found.id = root.ID
	if root.Type == string(oam.FQDN) {
		if org, _, err := subjectOrganization(ctx, v.Runner.Graph, root.ID); err == nil {
			found.org = graph.AssetLabel(org)
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.roots == nil {
		v.roots = map[string]webRootOf{}
	}
	v.roots[target] = found
	return found
}
