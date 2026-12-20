// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// declaredMax bounds the parties Declarations lists in each direction.
const declaredMax = 100

// DeclaredParty is an asset a page names, or a page that names an asset.
type DeclaredParty struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Declarations are what a crawled page says of its publisher: the
// components its status page reports and the third parties its subprocessor
// list names. For an organization they are the pages that name it as a
// subprocessor. They are read from stored properties and relations; nothing
// is fetched.
type Declarations struct {
	StatusComponents []string        `json:"status_components,omitempty"`
	Subprocessors    []DeclaredParty `json:"subprocessors,omitempty"`
	NamedBy          []DeclaredParty `json:"named_by,omitempty"`
	// More is set when more parties are stored than are listed.
	More bool `json:"more,omitempty"`
}

// DeclarationsOf reads what a URL declares, or which pages name an
// organization as a subprocessor, or nil when there is nothing. ev is the
// asset's evidence when the caller already read it; nil reads it.
func DeclarationsOf(ctx context.Context, g graph.Graph, a graph.Asset, ev []graph.Evidence) *Declarations {
	if g == nil {
		return nil
	}
	d := &Declarations{}
	switch a.Type {
	case "URL":
		if ev == nil {
			ev, _ = g.Evidence(ctx, a.ID, declaredMax)
		}
		d.StatusComponents = propertyValues(ev, semantics.StatusComponentProperty)
		sort.Strings(d.StatusComponents)
		d.Subprocessors, d.More = declaredEnds(ctx, g, a.ID, "out")
	case "Organization":
		d.NamedBy, d.More = declaredEnds(ctx, g, a.ID, "in")
	default:
		return nil
	}
	if len(d.StatusComponents)+len(d.Subprocessors)+len(d.NamedBy) == 0 {
		return nil
	}
	return d
}

// declaredEnds reads the assets at the other end of an asset's subprocessor
// relations in a direction, at most declaredMax, sorted by label, and
// whether more are stored.
func declaredEnds(ctx context.Context, g graph.Graph, id, dir string) ([]DeclaredParty, bool) {
	edges, err := g.Edges(ctx, id, dir, semantics.SubprocessorRelation, time.Time{})
	if err != nil {
		return nil, false
	}
	more := len(edges) > declaredMax
	if more {
		edges = edges[:declaredMax]
	}
	var out []DeclaredParty
	for _, e := range edges {
		other := e.ToID
		if dir == "in" {
			other = e.FromID
		}
		if a, err := g.GetAsset(ctx, other); err == nil {
			out = append(out, DeclaredParty{ID: a.ID, Label: graph.AssetLabel(a)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, more
}

// DeclaredVendorKind is the vendors lens heading of the parties a page's
// subprocessor list names (lens.json vendor_kinds).
func DeclaredVendorKind() string { return vendorKindOf(semantics.SubprocessorRelation) }

// StatusPagesReport is the subject's hosts that serve its status page, with
// the components each reports.
type StatusPagesReport struct {
	lensBase
	Pages []WebStatusPage `json:"pages"`
}

// FindStatusPages lists the subject's hosts that serve its status page, as
// the web lens does, without reading the rest of its web presence. It reads
// only.
func FindStatusPages(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (StatusPagesReport, error) {
	g = graph.Cached(g)
	var out StatusPagesReport
	s, err := newScope(ctx, g, schema, root, limits, LensWeb)
	if err != nil {
		return out, err
	}
	out.Pages = statusPages(ctx, g, s)
	out.lensBase = s.base()
	return out, nil
}
