// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/graph"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/review"
	oam "github.com/owasp-amass/open-asset-model"
)

// What the web interface's Home and Enumerations pages read that no tool
// gives in one answer.

const (
	// webTargets bounds the targets Home sums up, and webNewest the newest
	// names it lists.
	webTargets = 50
	webNewest  = 8
	// webScopeEntries bounds the scope entries of each type one answer lists.
	webScopeEntries = 200
)

// webAccess is what the link a page was opened with may do, and until when.
type webAccess struct {
	Operator bool `json:"operator"`
	// Reason says why the link cannot start, stop or change anything.
	Reason  string    `json:"reason,omitempty"`
	Expires time.Time `json:"expires"`
}

// webHome is the Home page. Runs and Targets are given to the operator's
// link only, as the tools that list them are.
type webHome struct {
	Access  webAccess   `json:"access"`
	Pending int         `json:"pending"`
	Running []runRow    `json:"running"`
	Targets []webTarget `json:"targets"`
	Watches int         `json:"watches"`
	Newest  []webName   `json:"newest"`
}

// webTarget is a target that was enumerated: its last enumeration and what
// is stored under it.
type webTarget struct {
	Target string `json:"target"`
	// ID is the target's asset once it is stored, and Organization whose
	// it is known to be.
	ID           string `json:"id,omitempty"`
	Organization string `json:"organization,omitempty"`
	Last         runRow `json:"last"`
	// EveryHours is how often a watch enumerates it, 0 without one.
	EveryHours float64 `json:"every_hours,omitempty"`
	// Names counts the host names under a domain, those first stored since
	// its last enumeration began as New; nil for what holds no names.
	Names *graph.NamesUnder `json:"names,omitempty"`
	// Pending counts the proposals its enumerations raised that await a
	// decision.
	Pending int `json:"pending"`
}

type webName struct {
	graph.StoredName
	Target string `json:"target"`
}

func (v *VizLinks) webAccess(l vizLink) webAccess {
	out := webAccess{Operator: l.review && v.Operator != nil, Expires: l.expires}
	switch {
	case !l.review:
		out.Reason = "This link only reads. Ask for one with amass viz -operator to start, stop and change things."
	case v.Operator == nil:
		out.Reason = "The server is not in operator mode, so nothing can be started, stopped or changed here."
	}
	return out
}

// webHome sums up what Home shows.
func (v *VizLinks) webHome(ctx context.Context, l vizLink) (webHome, error) {
	out := webHome{Access: v.webAccess(l), Running: []runRow{}, Targets: []webTarget{}, Newest: []webName{}}
	var pending []lenscli.PendingRecord
	if j := v.reviewJournal(); j != nil {
		var err error
		if pending, err = lenscli.PendingRecords(j, entityExists(ctx, v.Runner.Graph)); err != nil {
			return out, err
		}
	}
	out.Pending = len(pending)
	if !out.Access.Operator || v.Operator.Collect == nil {
		return out, nil
	}

	runs := v.Operator.Collect.Runs()
	every := map[string]float64{}
	if v.Operator.Watches != nil {
		list := v.Operator.Watches.List()
		out.Watches = len(list)
		for _, w := range list {
			for _, e := range w.Plan.Entries() {
				every[e.Value] = w.Interval.Hours()
			}
		}
	}

	// the runs come latest first, so a target's first is its last
	seen := map[string]bool{}
	for _, r := range runs {
		row := runRows([]collect.Run{r}, "", v.now())[0]
		if !r.Finished() {
			out.Running = append(out.Running, row)
		}
		for _, e := range r.Plan.Entries() {
			if e.Value == "" || seen[e.Value] || len(out.Targets) == webTargets {
				continue
			}
			seen[e.Value] = true
			out.Targets = append(out.Targets, v.webTarget(ctx, e, r, row, runs, pending, every[e.Value]))
		}
	}
	for _, t := range out.Targets {
		if t.Names == nil {
			continue
		}
		for _, n := range t.Names.Newest {
			out.Newest = append(out.Newest, webName{StoredName: n, Target: t.Target})
		}
		t.Names.Newest = nil
	}
	sort.SliceStable(out.Newest, func(i, j int) bool { return out.Newest[i].StoredAt.After(out.Newest[j].StoredAt) })
	// a name under two targets is listed once
	out.Newest = slices.CompactFunc(out.Newest, func(a, b webName) bool { return a.ID == b.ID })
	if len(out.Newest) > webNewest {
		out.Newest = out.Newest[:webNewest]
	}
	return out, nil
}

func (v *VizLinks) webTarget(ctx context.Context, e collect.ScopeEntry, last collect.Run, row runRow,
	runs []collect.Run, pending []lenscli.PendingRecord, every float64) webTarget {
	root := v.targetRoot(ctx, e.Value)
	t := webTarget{Target: e.Value, ID: root.id, Organization: root.org, Last: row, EveryHours: every}
	for _, p := range pending {
		if slices.ContainsFunc(collect.RunsAt(runs, p.Created),
			func(r collect.Run) bool { return r.Covers(e.Value) }) {
			t.Pending++
		}
	}
	if reader, ok := v.Runner.Graph.(graph.NameReader); ok && e.Type == "domain" {
		if names, err := reader.NamesUnder(ctx, e.Value, last.StartedAt, webNewest); err == nil {
			t.Names = &names
		}
	}
	return t
}

// webScope is a running enumeration's scope, each domain, network and
// autonomous system with how it came into it.
type webScope struct {
	Entries []webScopeEntry `json:"entries"`
	// Waiting are the questions whether to add something that the run
	// raised and nobody answered.
	Waiting []webWaiting `json:"waiting"`
	// Counts is how many entries of each type the scope holds, those the
	// page does not list (addresses, organizations) included.
	Counts map[string]int `json:"counts"`
}

type webScopeEntry struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	// Named is set for what the plan named.
	Named bool `json:"named,omitempty"`
	// Expansion is the proposal that brought it in, which can be retracted,
	// with the organization it was admitted for and how sure that was.
	Expansion  string   `json:"expansion,omitempty"`
	Org        string   `json:"org,omitempty"`
	Confidence int      `json:"confidence,omitempty"`
	Signals    []string `json:"signals,omitempty"`
	Reviewer   string   `json:"reviewer,omitempty"`
}

// webWaiting is a proposal the run raised that waits for a decision.
type webWaiting struct {
	ID       string `json:"id"`
	Question string `json:"question"`
}

// webRunScope lists a running enumeration's scope.
func (v *VizLinks) webRunScope(ctx context.Context, l vizLink, runID string) (webScope, error) {
	out := webScope{Entries: []webScopeEntry{}, Waiting: []webWaiting{}, Counts: map[string]int{}}
	run, err := v.liveRun(l, runID)
	if err != nil {
		return out, err
	}
	op := v.Operator

	named := map[string]bool{}
	for _, e := range run.Plan.Entries() {
		named[e.Value] = true
	}
	admitted := map[string]int{}
	var expansions []review.ScopeExpansion
	if op.Journal != nil {
		if expansions, err = op.Journal.AppliedScopeExpansions(); err != nil {
			return out, err
		}
		pending, err := lenscli.PendingRecords(op.Journal, entityExists(ctx, v.Runner.Graph))
		if err != nil {
			return out, err
		}
		for _, p := range pending {
			if p.Kind == "scope_expansion" && !p.Created.Before(run.StartedAt) {
				out.Waiting = append(out.Waiting, webWaiting{ID: p.ID, Question: v.askedOf(ctx, p)})
			}
		}
	}
	for i, e := range expansions {
		admitted[e.Kind()+"\x00"+e.Asset] = i
	}
	for _, t := range append([]oam.AssetType{oam.Organization}, scopeViewCounted...) {
		// the engine answers a type with no entries as not found
		assets, _ := op.Collect.Scope(ctx, run.ID, t)
		if len(assets) > 0 {
			out.Counts[string(t)] = len(assets)
		}
		if t != oam.FQDN && t != oam.Netblock && t != oam.AutonomousSystem {
			continue
		}
		for _, a := range assets[:min(len(assets), webScopeEntries)] {
			e := webScopeEntry{Type: string(t), Value: a.Key(), Named: named[a.Key()]}
			if i, ok := admitted[e.Type+"\x00"+e.Value]; ok && !e.Named {
				x := expansions[i]
				e.Expansion, e.Org, e.Signals, e.Reviewer = x.ID, x.Org, x.Signals, x.Reviewer
				e.Confidence = max(x.DecidedConfidence, x.Confidence)
			}
			out.Entries = append(out.Entries, e)
		}
	}
	sort.SliceStable(out.Entries, func(i, j int) bool { return out.Entries[i].Named && !out.Entries[j].Named })
	return out, nil
}

// graphStart is where the Graph page begins for a link to no subject: at the
// target enumerated last, else at a stored organization or domain.
func (v *VizLinks) graphStart(ctx context.Context, l vizLink) (graph.Asset, error) {
	if v.webAccess(l).Operator && v.Operator.Collect != nil {
		for _, r := range v.Operator.Collect.Runs() {
			if a, err := resolveSubject(ctx, v.Runner.Graph, r.Target()); err == nil {
				return a, nil
			}
		}
	}
	for _, t := range []oam.AssetType{oam.Organization, oam.FQDN} {
		if found, err := v.Runner.Graph.FindAssets(ctx, string(t), time.Time{}, 1); err == nil && len(found) > 0 {
			return found[0], nil
		}
	}
	return graph.Asset{}, errors.New("nothing is stored yet: enumerate a target first")
}
