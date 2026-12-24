// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

const (
	// webChangesShown bounds the assets of one type a page lists, and
	// webRelationsShown the relations of one kind.
	webChangesShown   = 500
	webRelationsShown = 50
	// webRunTail is how long after a run ended what it found may still be
	// stored.
	webRunTail = 10 * time.Minute
)

// webChanges is what a finished enumeration changed: what it stored first,
// and what was known before and it did not see.
type webChanges struct {
	Target string `json:"target"`
	// Owners are the organizations whose assets were compared as well.
	Owners []string `json:"owners"`
	// Known counts the assets stored before it began: none on a target's
	// first enumeration.
	Known     int                 `json:"known"`
	New       []webAssets         `json:"new"`
	Relations []webRelations      `json:"relations"`
	Gone      []webAssets         `json:"gone"`
	GoneTies  []webRelations      `json:"gone_relations"`
	Answers   []lens.AnswerChange `json:"answers"`
	// Partial says why there may be more changes than these.
	Partial string `json:"partial,omitempty"`
}

// webAssets are the changed assets of one type, by label; Count is all of
// them, also those not listed.
type webAssets struct {
	Type  string       `json:"type"`
	Count int          `json:"count"`
	Items []webChanged `json:"items"`
}

type webChanged struct {
	ID       string    `json:"id"`
	Label    string    `json:"label"`
	LastSeen time.Time `json:"last_seen,omitzero"`
}

// webRelations are the changed relations that are for one thing.
type webRelations struct {
	Purpose string   `json:"purpose"`
	Count   int      `json:"count"`
	Items   []webTie `json:"items"`
}

type webTie struct {
	From  webChanged `json:"from"`
	Label string     `json:"label"`
	To    webChanged `json:"to"`
}

// webRunChanges works out what a finished enumeration changed.
func (v *VizLinks) webRunChanges(ctx context.Context, l vizLink, runID string) (webChanges, error) {
	if a := v.webAccess(l); !a.Operator {
		return webChanges{}, errors.New(a.Reason)
	}
	if v.Operator.Collect == nil {
		return webChanges{}, errors.New("no engine is configured")
	}
	run, ok := v.Operator.Collect.Get(runID)
	if !ok {
		return webChanges{}, errors.New("no such enumeration")
	}
	if !run.Finished() {
		return webChanges{}, errors.New("the enumeration still runs")
	}

	ctx = lens.WithEveryChange(lens.WithUnvetted(lens.WithAdmitted(ctx, v.Journal.AdmittedDomains()),
		v.Journal.UnvettedDomains()))
	report, err := runChanges(ctx, v.Runner, run)
	if err != nil {
		return webChanges{}, err
	}
	return changesOfRun(report, run), nil
}

// changesOfRun keeps, of all that changed since a run started, what that run
// changed: not what a later one stored, or a later one did not see.
func changesOfRun(r lens.ChangesReport, run collect.Run) webChanges {
	out := webChanges{Target: graph.AssetLabel(r.Root), Owners: append([]string{}, r.Owners...), Known: r.Footprint,
		New: []webAssets{}, Relations: []webRelations{}, Gone: []webAssets{}, GoneTies: []webRelations{},
		Answers: []lens.AnswerChange{}}
	if r.Truncated {
		out.Partial = "Not everything was compared (" + r.Reason + "), so there may be more."
	}
	until := run.EndedAt.Add(webRunTail)
	mine := func(at time.Time) bool { return run.EndedAt.IsZero() || !at.After(until) }

	assets := map[string]map[string]*webAssets{lens.ChangeNewAssets: {}, lens.ChangeQuietAssets: {}}
	ties := map[string]map[string]*webRelations{lens.ChangeNewRelations: {}, lens.ChangeQuietRelations: {}}
	for _, c := range r.All {
		isNew := c.Kind == lens.ChangeNewAssets || c.Kind == lens.ChangeNewRelations
		if c.Kind == lens.ChangeNewAssets {
			// known before, or stored by a later run: not there when it began
			out.Known--
		}
		if (isNew && !mine(c.FirstStored)) || (!isNew && !c.LastSeen.Before(run.StartedAt)) {
			continue
		}
		seen := time.Time{}
		if !isNew {
			seen = c.LastSeen
		}

		if byType, ok := assets[c.Kind]; ok {
			g := byType[c.Key]
			if g == nil {
				g = &webAssets{Type: c.Key}
				byType[c.Key] = g
			}
			g.Count++
			g.Items = append(g.Items, webChanged{ID: c.Asset.ID, Label: graph.AssetLabel(c.Asset), LastSeen: seen})
			continue
		}
		g := ties[c.Kind][c.Key]
		if g == nil {
			g = &webRelations{Purpose: c.Key}
			ties[c.Kind][c.Key] = g
		}
		if g.Count++; len(g.Items) < webRelationsShown {
			g.Items = append(g.Items, webTie{From: webChanged{ID: c.Asset.ID, Label: graph.AssetLabel(c.Asset)},
				Label: c.Label, To: webChanged{ID: c.To.ID, Label: graph.AssetLabel(c.To)}})
		}
	}
	out.New, out.Gone = listAssets(assets[lens.ChangeNewAssets]), listAssets(assets[lens.ChangeQuietAssets])
	out.Relations, out.GoneTies = listTies(ties[lens.ChangeNewRelations]), listTies(ties[lens.ChangeQuietRelations])
	for _, a := range r.Answers {
		if mine(a.At) {
			out.Answers = append(out.Answers, a)
		}
	}
	return out
}

func listAssets(groups map[string]*webAssets) []webAssets {
	out := make([]webAssets, 0, len(groups))
	for _, g := range groups {
		slices.SortFunc(g.Items, func(a, b webChanged) int {
			return cmp.Or(strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label)), strings.Compare(a.ID, b.ID))
		})
		g.Items = g.Items[:min(len(g.Items), webChangesShown)]
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b webAssets) int { return cmp.Or(b.Count-a.Count, strings.Compare(a.Type, b.Type)) })
	return out
}

func listTies(groups map[string]*webRelations) []webRelations {
	out := make([]webRelations, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b webRelations) int {
		return cmp.Or(b.Count-a.Count, strings.Compare(a.Purpose, b.Purpose))
	})
	return out
}
