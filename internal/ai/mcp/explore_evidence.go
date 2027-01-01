// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/attack"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/export"
	"github.com/owasp-amass/amass/v6/internal/graph"
)

// The reports and the graph lead to each other: a report's name to its
// asset, a finding to the stored assets it rests on, and an asset to the
// problems found on it.

// assetNamed finds the stored asset with a report's name: exactly, never one
// that only resembles it.
func (v *VizLinks) assetNamed(ctx context.Context, name string) (explore.Node, error) {
	name = strings.TrimSpace(name)
	if name == "" || v.Runner.Graph == nil {
		return explore.Node{}, errors.New("a name is required")
	}
	if a, ok := attack.Named(ctx, v.Runner.Graph, name); ok {
		return explore.NodeOf(a), nil
	}
	hits, err := v.explorer().Search(ctx, name, nil, searchFieldsOf(v.Runner.Catalog))
	if err == nil {
		for _, h := range hits {
			if strings.EqualFold(h.Label, name) {
				return h.Node, nil
			}
		}
	}
	return explore.Node{}, fmt.Errorf("nothing stored is named %q", name)
}

// evidenceView is the stored assets a finding rests on, with what leads to
// them. Lit are those of the finding itself.
type evidenceView struct {
	Nodes []explore.Node `json:"nodes"`
	Edges []explore.Edge `json:"edges"`
	Lit   []string       `json:"lit"`
}

const (
	// maxEvidencePaths bounds the paths one request asks for, and
	// maxEvidenceClimb the assets read to find what leads to one.
	maxEvidencePaths = 100
	maxEvidenceClimb = 60
	// maxEvidenceDepth is how far above an asset what leads to it is looked
	// for: a certificate, its service, its host and the domains above.
	maxEvidenceDepth = 6
	evidenceEdges    = 40
)

// leadsTo are the types of asset another is reached through.
var leadsTo = []string{"FQDN", "IPAddress", "Service", "URL", "Netblock", "Organization"}

// evidenceDrawing gathers the assets and relations of an evidenceView, each
// once.
type evidenceDrawing struct {
	ctx   context.Context
	g     graph.Graph
	view  evidenceView
	drawn map[string]bool
	into  map[string][]graph.Relation
}

// evidence draws the paths of a finding, each a list of asset IDs joined by
// "~", from the root it was found for. Only what is stored is drawn.
func (v *VizLinks) evidence(ctx context.Context, root, paths string) (evidenceView, error) {
	list := commaList(paths)
	if v.Runner.Graph == nil || root == "" || len(list) == 0 {
		return evidenceView{}, errors.New("a root and the paths of the evidence are required")
	}
	if len(list) > maxEvidencePaths {
		list = list[:maxEvidencePaths]
	}
	d := evidenceDrawing{ctx: ctx, g: graph.Cached(v.Runner.Graph), drawn: map[string]bool{}, into: map[string][]graph.Relation{},
		view: evidenceView{Nodes: []explore.Node{}, Edges: []explore.Edge{}, Lit: []string{}}}
	d.asset(root)
	for _, p := range list {
		prev := root
		for _, id := range strings.Split(p, "~") {
			if !d.asset(id) {
				continue
			}
			if !slices.Contains(d.view.Lit, id) {
				d.view.Lit = append(d.view.Lit, id)
			}
			d.join(prev, id)
			prev = id
		}
	}
	return d.view, nil
}

// asset draws a stored asset, and reports whether there is one.
func (d *evidenceDrawing) asset(id string) bool {
	if d.drawn[id] {
		return true
	}
	a, err := d.g.GetAsset(d.ctx, id)
	if err != nil || a.ID == "" {
		return false
	}
	d.drawn[id] = true
	d.view.Nodes = append(d.view.Nodes, explore.NodeOf(a))
	return true
}

func (d *evidenceDrawing) relation(r graph.Relation) {
	if key := "edge " + r.ID; !d.drawn[key] {
		d.drawn[key] = true
		d.view.Edges = append(d.view.Edges, explore.Edge{ID: r.ID, From: r.FromID, To: r.ToID, Label: r.Label, Type: r.Type})
	}
}

// join draws the shortest way from one asset down to another over stored
// relations, or nothing when none is found within the bounds.
func (d *evidenceDrawing) join(from, to string) {
	if from == to {
		return
	}
	down := map[string]graph.Relation{} // the relation that leads on from an asset
	level := []string{to}
	seen := map[string]bool{to: true}
	for depth := 0; depth < maxEvidenceDepth && len(level) > 0 && len(seen) < maxEvidenceClimb; depth++ {
		var next []string
		for _, id := range level {
			for _, r := range d.above(id) {
				up := r.FromID
				if up == id {
					up = r.ToID
				}
				if seen[up] {
					continue
				}
				seen[up], down[up] = true, r
				if up == from {
					d.walk(down, from, to)
					return
				}
				next = append(next, up)
			}
		}
		level = next
	}
}

// walk draws the way join found.
func (d *evidenceDrawing) walk(down map[string]graph.Relation, from, to string) {
	for at := from; at != to; {
		r := down[at]
		other := r.ToID
		if other == at {
			other = r.FromID
		}
		if !d.asset(other) {
			return
		}
		d.relation(r)
		at = other
	}
}

// above are the relations over which an asset is reached: those that end at
// it, and a web address's to its host.
func (d *evidenceDrawing) above(id string) []graph.Relation {
	if r, ok := d.into[id]; ok {
		return r
	}
	var out []graph.Relation
	edges, _ := edgesUpTo(d.ctx, d.g, id, "in", evidenceEdges)
	for _, e := range edges {
		if a, err := d.g.GetAsset(d.ctx, e.FromID); err == nil && slices.Contains(leadsTo, a.Type) {
			out = append(out, e)
		}
	}
	if a, err := d.g.GetAsset(d.ctx, id); err == nil && a.Type == "URL" {
		edges, _ := edgesUpTo(d.ctx, d.g, id, "out", evidenceEdges)
		for _, e := range edges {
			if e.Label == "domain" {
				out = append(out, e)
			}
		}
	}
	d.into[id] = out
	return out
}

// ---- the problems found on an asset ----

// webFinding is a finding with its evidence, for a page that leads to it.
type webFinding struct {
	export.Finding
	Evidence [][]string `json:"evidence,omitempty"`
}

// foundAt is the findings of a subject as they were read.
type foundAt struct {
	at       time.Time
	subject  explore.Node
	findings []webFinding
}

// findingsKept is how long findings that were read answer for the assets
// they are about, before they are looked for again.
const findingsKept = 30 * time.Minute

// keepFindings gives a subject's findings with their evidence, and keeps
// them for the graph's details.
func (v *VizLinks) keepFindings(root graph.Asset, found []export.Finding) []webFinding {
	out := make([]webFinding, 0, len(found))
	for _, f := range found {
		w := webFinding{Finding: f, Evidence: f.Evidence}
		if w.AssetID == "" && len(f.Evidence) > 0 {
			last := f.Evidence[0]
			w.AssetID = last[len(last)-1]
		}
		out = append(out, w)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.findings == nil {
		v.findings = map[string]foundAt{}
	}
	v.findings[root.ID] = foundAt{at: v.now(), subject: explore.NodeOf(root), findings: out}
	return out
}

// assetFindingsView is the problems found on one asset. Read is set when
// they were looked for; Subject is what they were looked for in.
type assetFindingsView struct {
	Read     bool           `json:"read"`
	Subject  *explore.Node  `json:"subject,omitempty"`
	Findings []assetProblem `json:"findings"`
}

// assetProblem is one problem, with how many vulnerabilities it stands for.
type assetProblem struct {
	Severity        string `json:"severity"`
	Title           string `json:"title"`
	Detail          string `json:"detail,omitempty"`
	Fix             string `json:"fix,omitempty"`
	Vulnerabilities int    `json:"vulnerabilities,omitempty"`
}

// assetFindings gives the problems found on an asset: those kept from the
// findings read last, or, when asked to read, of the domain or organization
// the asset is part of.
func (v *VizLinks) assetFindings(ctx context.Context, id string, read bool) (assetFindingsView, error) {
	out := assetFindingsView{Findings: []assetProblem{}}
	if id == "" || v.Runner.Graph == nil {
		return out, errors.New("an asset ID is required")
	}
	root, ok := v.findingsRoot(ctx, id)
	if ok && read {
		if _, err := v.runReport(ctx, v.reading(ctx), "findings", root, ""); err != nil {
			return out, err
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	for subject, f := range v.findings {
		if v.now().Sub(f.at) > findingsKept {
			delete(v.findings, subject)
			continue
		}
		here := problemsOn(f.findings, id)
		if (ok && subject == root.ID) || len(here) > 0 {
			out.Read = true
			if out.Subject == nil || len(here) > len(out.Findings) {
				node := f.subject
				out.Subject, out.Findings = &node, append([]assetProblem{}, here...)
			}
		}
	}
	if out.Subject == nil && ok {
		node := explore.NodeOf(root)
		out.Subject = &node
	}
	return out, nil
}

// problemsOn are the findings that rest on an asset, each once.
func problemsOn(found []webFinding, id string) []assetProblem {
	var out []assetProblem
	for _, f := range found {
		if f.AssetID != id && !slices.ContainsFunc(f.Evidence, func(p []string) bool { return slices.Contains(p, id) }) {
			continue
		}
		p := assetProblem{Severity: f.Severity, Title: f.Title, Detail: f.Detail, Fix: f.Fix}
		i := slices.IndexFunc(out, func(x assetProblem) bool {
			return x.Severity == p.Severity && x.Title == p.Title && x.Detail == p.Detail
		})
		if i < 0 {
			i, out = len(out), append(out, p)
		}
		if f.Vulnerability != "" {
			out[i].Vulnerabilities++
		}
	}
	return out
}

// findingsRoot is the domain or organization whose findings tell about an
// asset: the registered domain of the host it is or is reached through.
func (v *VizLinks) findingsRoot(ctx context.Context, id string) (graph.Asset, bool) {
	g := graph.Cached(v.Runner.Graph)
	d := evidenceDrawing{ctx: ctx, g: g, into: map[string][]graph.Relation{}}
	level, seen := []string{id}, map[string]bool{id: true}
	for depth := 0; depth < maxEvidenceDepth && len(level) > 0 && len(seen) < maxEvidenceClimb; depth++ {
		var next []string
		for _, at := range level {
			a, err := g.GetAsset(ctx, at)
			if err != nil {
				continue
			}
			switch a.Type {
			case "Organization":
				if depth == 0 {
					return a, true
				}
				continue
			case "FQDN":
				name := graph.FQDNName(a)
				if apex := graph.RegisteredDomain(name); apex != "" && apex != name {
					if top, ok := attack.Named(ctx, g, apex); ok {
						return top, true
					}
				}
				return a, true
			}
			for _, r := range d.above(at) {
				up := r.FromID
				if up == at {
					up = r.ToID
				}
				if !seen[up] {
					seen[up] = true
					next = append(next, up)
				}
			}
		}
		level = next
	}
	return graph.Asset{}, false
}
