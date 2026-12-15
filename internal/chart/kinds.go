// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package chart

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/viz"
)

// Kind is one chart of a domain or an organization, drawn from what a lens
// finds.
type Kind struct {
	Name        string
	Description string
	// ExplorerOnly is set for a chart only the explorer draws: a grid or
	// dates, which no picture shows well.
	ExplorerOnly bool
	build        func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		limits lens.LensLimits) (Chart, error)
}

// top is how many rows a chart of counts shows.
const top = 15

// footprintAssets bounds the assets the types chart counts.
const footprintAssets = 20000

// Kinds are the charts, by name.
var Kinds = []Kind{
	{Name: "types", Description: "the assets it controls, by type, in the explorer's type colours", build: types},
	{Name: "ports", Description: "its services by port", build: ports},
	{Name: "products", Description: "the software its services run", build: products},
	{Name: "certs", Description: "what the certificates lens finds: expired, expiring, weak and the rest",
		build: certs},
	{Name: "issuers", Description: "the certificate authorities its certificates come from", build: issuers},
	{Name: "concentration", Description: "the share of its largest provider for DNS, registration, " +
		"certificates, hosting and mail, coloured by how much it depends on one", build: concentration},
	{Name: "changes", Description: "the assets first stored, and those not seen, in the changes lens's " +
		"default window (30 days), by type",
		build: changes},
	{Name: "hosts", Description: "which ports each host offers services on, those unusual for the service " +
		"marked", build: hostPorts, ExplorerOnly: true},
	{Name: "expiry", Description: "when each certificate expires, by authority, those expired or expiring " +
		"soon marked", build: expiry, ExplorerOnly: true},
}

// KindNamed returns a chart kind by name.
func KindNamed(name string) (Kind, error) {
	for _, k := range Kinds {
		if k.Name == name {
			return k, nil
		}
	}
	return Kind{}, fmt.Errorf("chart %q: use %s", name, strings.Join(KindNames(), ", "))
}

// KindNames are the names of the chart kinds drawn as pictures.
func KindNames() []string {
	var out []string
	for _, k := range Kinds {
		if !k.ExplorerOnly {
			out = append(out, k.Name)
		}
	}
	return out
}

// Build draws the chart of a kind for a domain or an organization.
func (k Kind) Build(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	c, err := k.build(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	if len(c.Labels) == 0 && (c.Matrix == nil || len(c.Matrix.Cells) == 0) && len(c.Dates) == 0 {
		return Chart{}, fmt.Errorf("%s has nothing to chart for %s", k.Name, graph.AssetLabel(root))
	}
	return c, nil
}

// cut notes a chart drawn from part of what the lens would read.
func cut(c Chart, truncated bool, reason string) Chart {
	if truncated {
		note := "partial"
		if reason != "" {
			note += ": " + reason
		}
		if c.Subtitle != "" {
			c.Subtitle += " · "
		}
		c.Subtitle += note
	}
	return c
}

// counts is a chart of the largest counts in m, largest first, each bar
// naming the stored assets members gives for its key.
func counts(title, unit string, m map[string]int, color func(string) string, members memberSet) Chart {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	c := Chart{Title: title, Unit: unit, Series: []Series{{}}}
	if len(keys) > top {
		c.Subtitle = fmt.Sprintf("the %d largest of %d", top, len(keys))
		keys = keys[:top]
	}
	for _, k := range keys {
		c.Labels = append(c.Labels, k)
		c.Series[0].Values = append(c.Series[0].Values, float64(m[k]))
		if color != nil {
			c.Series[0].Colors = append(c.Series[0].Colors, color(k))
		}
	}
	c.Series[0].Members = members.of(c.Labels)
	return c
}

// memberSet is the stored assets each key of a chart counts.
type memberSet map[string][]string

// add notes that key counts the asset id, up to MaxMembers.
func (m memberSet) add(key, id string) {
	if id == "" || len(m[key]) >= MaxMembers {
		return
	}
	for _, have := range m[key] {
		if have == id {
			return
		}
	}
	m[key] = append(m[key], id)
}

// of is the members of each label, in order; nil when none has any.
func (m memberSet) of(labels []string) [][]string {
	if len(m) == 0 {
		return nil
	}
	out := make([][]string, len(labels))
	for i, l := range labels {
		out[i] = m[l]
		if out[i] == nil {
			out[i] = []string{}
		}
	}
	return out
}

// groupMembers is the members of change groups, by key.
func groupMembers(list []lens.ChangeGroup) memberSet {
	m := memberSet{}
	for _, g := range list {
		for _, id := range g.IDs {
			m.add(g.Key, id)
		}
	}
	return m
}

// groups is a map of the counts of change groups.
func groups(list []lens.ChangeGroup) map[string]int {
	m := map[string]int{}
	for _, g := range list {
		m[g.Key] += g.Count
	}
	return m
}

func title(what string, root graph.Asset) string {
	return what + " — " + graph.AssetLabel(root)
}

func types(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.SearchControlled(ctx, g, schema, root, nil, footprintAssets, limits)
	if err != nil {
		return Chart{}, err
	}
	colors := viz.TypeColors()
	// the assets matched, each counted under its type
	members := memberSet{}
	for _, m := range r.Matches {
		if len(m.Nodes) > 0 {
			a := m.Nodes[len(m.Nodes)-1]
			members.add(a.Type, a.ID)
		}
	}
	c := counts(title("What it controls", root), "assets", r.FootprintTypes,
		func(t string) string { return colors[t] }, members)
	return cut(c, r.Truncated, r.Reason), nil
}

func ports(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindServices(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	members := memberSet{}
	for _, s := range r.Services {
		for _, p := range s.Ports {
			members.add(p, s.Service.ID)
		}
	}
	return cut(counts(title("Services by port", root), "services", r.ByPort, nil, members), r.Truncated, r.Reason), nil
}

func products(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindServices(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	members := memberSet{}
	for _, s := range r.Services {
		for _, p := range s.Identified {
			members.add(strings.TrimSpace(p.Product+" "+p.Version), s.Service.ID)
		}
	}
	return cut(counts(title("Software its services run", root), "services", r.ByProduct, nil, members),
		r.Truncated, r.Reason), nil
}

// certColors are the certificate findings' colours: what to fix first is red.
var certColors = map[string]string{lens.CertExpired: "bad", lens.CertExpiring: "warn",
	lens.CertMismatch: "bad", lens.CertWeak: "warn", lens.CertWeakKey: "warn", lens.CertSelfIssued: "warn"}

func certs(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindCertificates(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	m := map[string]int{}
	members := memberSet{}
	for _, f := range r.Findings {
		k := strings.ReplaceAll(f.Kind, "_", " ")
		m[k]++
		members.add(k, f.ID)
	}
	c := counts(title("Certificate findings", root), "certificates", m, func(k string) string {
		if col, ok := certColors[strings.ReplaceAll(k, " ", "_")]; ok {
			return col
		}
		return "accent"
	}, members)
	c.Subtitle = strings.TrimPrefix(c.Subtitle+fmt.Sprintf(" · of %d certificates", r.Certificates), " · ")
	return cut(c, r.Truncated, r.Reason), nil
}

func issuers(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindCertificates(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	return cut(counts(title("Certificate authorities", root), "certificates", groups(r.Issuers), nil,
		groupMembers(r.Issuers)), r.Truncated, r.Reason), nil
}

// levelColors colour a dependency by how much rests on one provider.
var levelColors = map[string]string{lens.ConcentrationSingle: "bad", lens.ConcentrationDominant: "warn",
	lens.ConcentrationDiverse: "good", lens.ConcentrationOwn: "accent", lens.ConcentrationFew: "muted"}

func concentration(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindConcentration(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	c := Chart{Title: title("Reliance on one provider", root), Unit: "%", Max: 112,
		Subtitle: "red: a single point of failure · amber: concentrated · green: spread", Series: []Series{{}}}
	for _, cat := range r.Categories {
		name := cat.Category
		if len(cat.Providers) > 0 {
			name += " (" + cat.Providers[0].Key + ")"
		}
		c.Labels = append(c.Labels, name)
		c.Series[0].Values = append(c.Series[0].Values, cat.TopShare*100)
		c.Series[0].Colors = append(c.Series[0].Colors, levelColors[cat.Level])
	}
	return cut(c, r.Truncated, r.Reason), nil
}

func changes(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	since := lens.DefaultChangesSince()
	r, err := lens.FindChanges(ctx, g, schema, root, since, limits)
	if err != nil {
		return Chart{}, err
	}
	added, quiet := groups(r.NewAssets), groups(r.QuietAssets)
	all := map[string]int{}
	for k, v := range added {
		all[k] += v
	}
	for k, v := range quiet {
		all[k] += v
	}
	order := counts("", "", all, nil, nil).Labels
	c := Chart{Title: title("Changes since "+since.Format(time.DateOnly), root), Unit: "assets",
		Labels: order, Series: []Series{{Name: "first stored", Color: "good"}, {Name: "not seen since", Color: "muted"}}}
	for _, k := range order {
		c.Series[0].Values = append(c.Series[0].Values, float64(added[k]))
		c.Series[1].Values = append(c.Series[1].Values, float64(quiet[k]))
	}
	c.Series[0].Members = groupMembers(r.NewAssets).of(order)
	c.Series[1].Members = groupMembers(r.QuietAssets).of(order)
	return cut(c, r.Truncated, r.Reason), nil
}
