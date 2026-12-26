// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
)

// defaultPathDepth is the most relations a path has unless -depth says so.
const defaultPathDepth = 6

// pathsShown is the most assets paths are shown to.
const pathsShown = 50

// pathRequest is what amass lens paths is asked for.
type pathRequest struct {
	domain, org string
	// from names an asset to start from, in place of a domain or an
	// organization. to names the asset to reach, or types of assets.
	from, to  string
	direction string
	since     time.Time
	depth     int
}

// pathsReport is what amass lens paths prints.
type pathsReport struct {
	From graph.Asset `json:"from"`
	To   string      `json:"to"`
	// Paths are the stored paths, the shortest to each asset, as relations in
	// order from the start.
	Paths []graph.PlanMatch `json:"paths"`
	// Complete is false when the search stopped before it had looked at
	// every path of the depth, with why in Limit.
	Complete bool   `json:"complete"`
	Limit    string `json:"limit,omitempty"`
	Depth    int    `json:"depth"`
}

// listPaths prints how an asset leads to another, or to each asset of a type,
// through the relations stored.
func listPaths(ctx context.Context, g groupGraph, req pathRequest, format string, out io.Writer) error {
	if format != "text" && format != "json" {
		return fmt.Errorf("paths format %q: use text or json", format)
	}
	if strings.TrimSpace(req.to) == "" {
		return errors.New("-to is required: an asset (192.0.2.10, www.example.com, \"Example Corp\") or a type (IPAddress)")
	}

	if !slices.Contains([]string{"", "in", "out", "both"}, req.direction) {
		return errors.New("-direction must be in, out or both")
	}

	roots, err := pathStart(ctx, g, req)
	if err != nil {
		return err
	}
	search := graph.PathSearchRequest{Direction: req.direction, MaxDepth: req.depth, MaxMatches: pathsShown}
	if !req.since.IsZero() {
		search.Since = req.since.Format(time.RFC3339)
	}
	if search.MaxDepth == 0 {
		search.MaxDepth = defaultPathDepth
	}
	if search.TargetTypes = assetTypes(req.to); len(search.TargetTypes) == 0 {
		ends, err := assetsNamed(ctx, g, req.to)
		if err != nil {
			return fmt.Errorf("-to: %w", err)
		}
		for _, end := range ends {
			search.TargetIDs = append(search.TargetIDs, end.ID)
		}
	}

	r, err := findPaths(ctx, g, roots, search)
	if err != nil {
		return err
	}
	r.To = strings.TrimSpace(req.to)
	if format == "json" {
		return writeJSON(out, r)
	}
	_, err = fmt.Fprint(out, r.text())
	return err
}

// pathStart returns the asset the paths start from; an organization's name
// may have several.
func pathStart(ctx context.Context, g groupGraph, req pathRequest) ([]graph.Asset, error) {
	if strings.TrimSpace(req.from) == "" {
		if strings.TrimSpace(req.domain) == "" && strings.TrimSpace(req.org) == "" {
			return nil, errors.New("-d, -org or -from is required")
		}
		root, err := groupRoot(ctx, g, req.domain, req.org)
		return []graph.Asset{root}, err
	}
	if req.domain != "" || req.org != "" {
		return nil, errors.New("give only one of -d, -org and -from")
	}
	ends, err := assetsNamed(ctx, g, req.from)
	if err != nil {
		return nil, fmt.Errorf("-from: %w", err)
	}
	return ends, nil
}

// assetTypes returns the asset types a comma-separated list names, or none
// when a word of it is not a type.
func assetTypes(list string) []string {
	known := map[string]string{}
	for _, f := range (oamrepo.Catalog{}).SearchFields() {
		known[strings.ToLower(f.Type)] = f.Type
	}
	var types []string
	for _, word := range strings.Split(list, ",") {
		t, ok := known[strings.ToLower(strings.TrimSpace(word))]
		if !ok {
			return nil
		}
		types = append(types, t)
	}
	return types
}

// assetsNamed returns the stored assets a value names.
func assetsNamed(ctx context.Context, g groupGraph, value string) ([]graph.Asset, error) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return nil, errors.New("the database cannot look up an asset by its name")
	}
	for _, sel := range graph.SelectorsFor(value) {
		res, err := resolver.ResolveAsset(ctx, sel, 10)
		if err != nil {
			return nil, err
		}
		if len(res.Candidates) > 0 {
			found := make([]graph.Asset, len(res.Candidates))
			for i, c := range res.Candidates {
				found[i] = c.Asset
			}
			return found, nil
		}
	}
	return nil, fmt.Errorf("no stored asset is named %q", strings.TrimSpace(value))
}

// findPaths searches from the first of the roots that leads to a target. The
// search looks at a limited number of assets, and a domain has more relations
// than most of what it leads to, so with assets to reach it starts from those
// first, and then from the root.
func findPaths(ctx context.Context, g graph.Graph, roots []graph.Asset, req graph.PathSearchRequest) (pathsReport, error) {
	limits := graph.DefaultLimits()
	limits.MaxNodes, limits.MaxEdges, limits.MaxPerNode = 2000, 4000, 500
	limits.MaxDepth = max(limits.MaxDepth, req.MaxDepth)

	r := pathsReport{From: roots[0], Depth: req.MaxDepth, Paths: []graph.PlanMatch{}}
	if len(req.TargetIDs) > 0 {
		back := req
		back.Direction = map[string]string{"in": "out", "out": "in"}[req.Direction]
		back.TargetIDs = nil
		for _, root := range roots {
			back.TargetIDs = append(back.TargetIDs, root.ID)
		}
		r.Complete = true
		for _, id := range req.TargetIDs {
			back.StartID = id
			found, err := graph.SearchPaths(ctx, g, oamrepo.Catalog{}, limits, back)
			if err != nil {
				return r, err
			}
			for _, p := range found.Matches {
				slices.Reverse(p.Nodes)
				slices.Reverse(p.Edges)
				r.Paths = append(r.Paths, p)
			}
			r.Complete = r.Complete && found.Exhausted
			r.Limit = found.Reason
		}
		if len(r.Paths) > 0 || r.Complete {
			if len(r.Paths) > 0 {
				r.From = r.Paths[0].Nodes[0]
				r.Complete, r.Limit = true, ""
			}
			return r, nil
		}
	}

	for _, root := range roots {
		req.StartID = root.ID
		found, err := graph.SearchPaths(ctx, g, oamrepo.Catalog{}, limits, req)
		if err != nil {
			return r, err
		}
		if len(found.Matches) > 0 || root.ID == roots[len(roots)-1].ID {
			r.From, r.Paths, r.Complete, r.Limit = root, found.Matches, found.Exhausted, found.Reason
			break
		}
	}
	return r, nil
}

func (r pathsReport) text() string {
	var b strings.Builder
	name := func(a graph.Asset) string { return fmt.Sprintf("%s [%s]", graph.AssetLabel(a), a.Type) }
	fmt.Fprintf(&b, "Paths from %s to %s, of up to %d relations: %d\n", name(r.From), r.To, r.Depth, len(r.Paths))
	for i, p := range r.Paths {
		fmt.Fprintf(&b, "\n%d. %s\n", i+1, name(p.Nodes[0]))
		for j, e := range p.Edges {
			// an arrow points the way the relation is stored
			link := "-- " + e.Label + " -->"
			if e.FromID != p.Nodes[j].ID {
				link = "<-- " + e.Label + " --"
			}
			fmt.Fprintf(&b, "     %s %s\n", link, name(p.Nodes[j+1]))
		}
	}
	if !r.Complete {
		fmt.Fprintf(&b, "\nThe search stopped early (%s), so there may be more. Name one asset with -to, or lower -depth.\n",
			r.Limit)
	}
	return b.String()
}
