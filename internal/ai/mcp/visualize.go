// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/viz"
)

// ToolVisualize draws a subject: its footprint, correlation or infrastructure.
const ToolVisualize = "visualize"

const (
	// vizMaxAssets bounds a footprint drawing.
	vizMaxAssets = 3000
	// vizDetailNodes is the largest graph drawn node by node in Mermaid.
	vizDetailNodes = 40
	vizLinkTTL     = time.Hour
	vizLinkPrefix  = "/viz/"
	maxVizLinks    = 128
)

// The views the visualize tool draws.
const (
	// ViewFootprint is what the subject controls (the controlled-assets
	// lens).
	ViewFootprint = "footprint"
	// ViewCorrelation is the horizontal correlation of the subject's
	// organization: its domains by ring, tied to it by their signals.
	ViewCorrelation = "correlation"
	// ViewInfrastructure is where the subject's names are hosted (the
	// network lens): names, aliases, addresses, networks, autonomous
	// systems and the parties holding them, by layer.
	ViewInfrastructure = "infrastructure"
)

// vizViews are the views the visualize tool draws.
var vizViews = []string{ViewFootprint, ViewCorrelation, ViewInfrastructure}

// viewLayers are the layers a view's 3D page stacks in depth, none for a
// footprint.
func viewLayers(view string) []string {
	switch view {
	case ViewCorrelation:
		return viz.Rings
	case ViewInfrastructure:
		return viz.InfrastructureLayers
	}
	return nil
}

// vizDownload is a file a drawing link serves, by its suffix.
type vizDownload struct {
	contentType string
	file        string
	write       func(io.Writer, []viz.Node, []viz.Edge) error
}

var vizDownloads = map[string]vizDownload{
	".json":    {"application/json", "amass-graph.json", viz.WriteJSON},
	".cyjs":    {"application/json", "amass-graph.cyjs", viz.WriteCytoscape},
	".graphml": {"application/graphml+xml", "amass-graph.graphml", viz.WriteGraphML},
	".dot":     {"text/vnd.graphviz; charset=utf-8", "amass-graph.dot", viz.WriteDOT},
	".gexf":    {"application/gexf+xml", "amass-graph.gexf", viz.WriteGEXFData},
}

// VizLinks serves interactive drawings of a subject at unguessable local
// links, so an assistant can hand the user a graph to explore in a browser,
// in 2D or 3D, or to open in Gephi, Cytoscape, yEd or Graphviz.
type VizLinks struct {
	BaseURL string
	Runner  ai.ToolRunner
	// Journal is the review journal, whose scope expansions the
	// correlation view draws; without one it draws what the related-domains
	// lens finds.
	Journal *review.Journal
	Now     func() time.Time

	mu    sync.Mutex
	links map[string]vizLink
}

type vizLink struct {
	subject string
	view    string
	expires time.Time
	// drawing is what the visualize call drew: its pages and files are
	// served from it, not drawn again for each (a correlation takes about a
	// minute to draw on a large organization)
	drawing *drawing
}

func (v *VizLinks) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}

	return time.Now()
}

// New issues a link for a view of a subject.
func (v *VizLinks) New(subject, view string, d *drawing) (string, error) {
	id := newSessionID()
	if id == "" || v.BaseURL == "" {
		return "", errors.New("links are not available")
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.links == nil {
		v.links = map[string]vizLink{}
	}
	for k, l := range v.links {
		if v.now().After(l.expires) {
			delete(v.links, k)
		}
	}
	if len(v.links) >= maxVizLinks {
		return "", errors.New("too many open drawing links; wait for them to expire")
	}

	v.links[id] = vizLink{subject: subject, view: view, expires: v.now().Add(vizLinkTTL), drawing: d}
	return strings.TrimSuffix(v.BaseURL, "/") + vizLinkPrefix + id, nil
}

// ServeHTTP renders a link: a page (2D or 3D, chosen by ?view=2d
// or ?view=3d; a footprint opens in 2D, a correlation in 3D with its rings
// stacked in depth and an infrastructure drawing in 3D with its layers
// stacked), or a file by its suffix (.json, .cyjs, .graphml, .dot, .gexf).
func (v *VizLinks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet || !validOrigin(r) {
		http.Error(w, "not allowed", http.StatusForbidden)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, vizLinkPrefix)
	if link, request, ok := strings.Cut(id, exploreAPIPath); ok {
		v.mu.Lock()
		l, found := v.links[link]
		v.mu.Unlock()
		if !found || v.now().After(l.expires) {
			http.Error(w, "this drawing link has expired; ask your assistant for a new one", http.StatusNotFound)
			return
		}
		v.serveExplore(w, r, l, request)
		return
	}
	ext := path.Ext(id)
	download, isFile := vizDownloads[ext]
	if ext != "" && !isFile {
		http.Error(w, "no such drawing format", http.StatusNotFound)
		return
	}
	id = strings.TrimSuffix(id, ext)
	page := r.URL.Query().Get("view")
	if page != "" && page != "2d" && page != "3d" {
		http.Error(w, "view is 2d or 3d", http.StatusBadRequest)
		return
	}
	v.mu.Lock()
	l, ok := v.links[id]
	v.mu.Unlock()
	if !ok || v.now().After(l.expires) {
		http.Error(w, "this drawing link has expired; ask your assistant for a new one", http.StatusNotFound)
		return
	}

	d := l.drawing
	if d == nil {
		ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(), v.Journal.AdmittedDomains()),
			v.Journal.UnvettedDomains()), 2*time.Minute)
		defer cancel()
		drawn, err := drawSubject(ctx, v.Runner, v.Journal, l.subject, l.view)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		d = &drawn
	}
	if isFile {
		w.Header().Set("Content-Type", download.contentType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+download.file+`"`)
		_ = download.write(w, d.nodes, d.edges)
		return
	}

	// the page shows collected names; it may run its own script and its
	// graph library only
	nonce := newSessionID()
	if nonce == "" {
		http.Error(w, "the drawing could not be prepared", http.StatusInternalServerError)
		return
	}
	layers := viewLayers(l.view)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	dims := 2
	if page == "3d" || (page == "" && layers != nil) {
		dims = 3
	}
	w.Header().Set("Content-Security-Policy", viz.ThreePolicy(nonce))
	_ = viz.WritePage(w, nonce, d.title, d.nodes, d.edges, layers, dims)
}

// drawing is a view of a subject, ready to write in any format.
type drawing struct {
	nodes []viz.Node
	edges []viz.Edge
	title string
	// footprint is the controlled-assets report of a footprint drawing.
	footprint lens.ControlledReport
	// org is the organization of a correlation drawing.
	org graph.Asset
	// network is the network lens's report of an infrastructure drawing.
	network lens.NetworkReport
}

// drawSubject draws a view of a subject.
func drawSubject(ctx context.Context, runner ai.ToolRunner, journal *review.Journal, subject,
	view string) (drawing, error) {
	if view == ViewCorrelation {
		nodes, edges, org, err := correlation(ctx, runner, journal, subject)
		return drawing{nodes: nodes, edges: edges, org: org,
			title: "correlation of " + graph.AssetLabel(org)}, err
	}
	if view == ViewInfrastructure {
		nodes, edges, report, err := infrastructure(ctx, runner, subject)
		return drawing{nodes: nodes, edges: edges, network: report,
			title: "infrastructure of " + graph.AssetLabel(report.Root)}, err
	}

	nodes, edges, report, err := footprint(ctx, runner, subject)
	return drawing{nodes: nodes, edges: edges, footprint: report,
		title: "footprint of " + graph.AssetLabel(report.Root)}, err
}

// resolveSubject finds the asset a user names: a domain or an organization.
func resolveSubject(ctx context.Context, g graph.Graph, subject string) (graph.Asset, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return graph.Asset{}, errors.New("a subject (a domain or an organization's name) is required")
	}
	if !strings.ContainsAny(subject, " \t") && strings.Contains(strings.Trim(subject, "."), ".") {
		resolver, ok := g.(graph.AssetResolver)
		if !ok {
			return graph.Asset{}, errors.New("the database cannot look up names")
		}

		name := strings.ToLower(strings.Trim(subject, "."))
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: name}, 1)
		if err != nil {
			return graph.Asset{}, err
		}
		if len(res.Candidates) == 0 {
			return graph.Asset{}, fmt.Errorf("%s is not in the database; enumerate it first", name)
		}

		return res.Candidates[0].Asset, nil
	}

	searcher, ok := g.(graph.OrgSearchGraph)
	if !ok {
		return graph.Asset{}, errors.New("the database cannot look up organizations")
	}

	// Shared resolve/suggest: one exact name is used directly; a misspelled or
	// partial name, or several same-name organizations, come back as ranked
	// candidates to choose from.
	res, err := graph.ResolveOrSuggest(ctx, searcher, subject, 5)
	if err != nil {
		return graph.Asset{}, err
	}
	switch res.Status {
	case graph.StatusMatched:
		return *res.Match, nil
	case graph.StatusSuggestions:
		names := make([]string, 0, len(res.Candidates))
		for _, c := range res.Candidates {
			label := c.Name
			if c.Jurisdiction != "" {
				label += " [" + c.Jurisdiction + "]"
			}
			names = append(names, label)
		}
		return graph.Asset{}, fmt.Errorf("no exact match for organization %q; did you mean: %s", subject,
			strings.Join(names, "; "))
	}

	return graph.Asset{}, fmt.Errorf("no organization matches %q", subject)
}

// footprint computes the drawing of a subject's controlled footprint.
func footprint(ctx context.Context, runner ai.ToolRunner, subject string) ([]viz.Node, []viz.Edge,
	lens.ControlledReport, error) {
	if runner.Graph == nil || runner.Catalog == nil {
		return nil, nil, lens.ControlledReport{}, errors.New("no database is configured")
	}

	root, err := resolveSubject(ctx, runner.Graph, subject)
	if err != nil {
		return nil, nil, lens.ControlledReport{}, err
	}

	report, err := lens.SearchControlled(ctx, runner.Graph, runner.Catalog, root, nil, vizMaxAssets, lens.LensLimits{})
	if err != nil {
		return nil, nil, report, err
	}

	nodes, edges := viz.FootprintGraph(report)
	return nodes, edges, report, nil
}

// infrastructure computes the drawing of where a subject's names are hosted.
func infrastructure(ctx context.Context, runner ai.ToolRunner, subject string) ([]viz.Node, []viz.Edge,
	lens.NetworkReport, error) {
	if runner.Graph == nil || runner.Catalog == nil {
		return nil, nil, lens.NetworkReport{}, errors.New("no database is configured")
	}

	root, err := resolveSubject(ctx, runner.Graph, subject)
	if err != nil {
		return nil, nil, lens.NetworkReport{}, err
	}

	report, err := lens.FindNetworkInfrastructure(ctx, runner.Graph, runner.Catalog, root, lens.LensLimits{})
	if err != nil {
		return nil, nil, report, err
	}

	nodes, edges := viz.InfrastructureGraph(report)
	return nodes, edges, report, nil
}

// correlation computes the drawing of the horizontal correlation of a
// subject's organization: the organization itself, or the organization of a
// domain (its registrant, else the one publishing it as its official
// website). A domain named is taken as the organization's own, as a session
// takes the domains in its scope.
func correlation(ctx context.Context, runner ai.ToolRunner, journal *review.Journal, subject string) ([]viz.Node,
	[]viz.Edge, graph.Asset, error) {
	if runner.Graph == nil || runner.Catalog == nil {
		return nil, nil, graph.Asset{}, errors.New("no database is configured")
	}

	root, err := resolveSubject(ctx, runner.Graph, subject)
	if err != nil {
		return nil, nil, graph.Asset{}, err
	}

	org, own := root, []string(nil)
	if root.Type != "Organization" {
		domain := graph.ContentString(root, "name")
		if apex := graph.RegisteredDomain(domain); apex != "" && apex != domain {
			if a, err := resolveSubject(ctx, runner.Graph, apex); err == nil {
				root, domain = a, apex
			}
		}
		if org, err = registrantOrganization(ctx, runner.Graph, root); err != nil {
			return nil, nil, graph.Asset{}, err
		}
		own = []string{domain}
	}

	var report lens.RelatedDomainsReport
	if own != nil {
		report, err = lens.FindRelatedDomainsAnchored(ctx, runner.Graph, runner.Catalog, org.ID, own)
	} else {
		report, err = lens.FindRelatedDomains(ctx, runner.Graph, runner.Catalog, org.ID)
	}
	if err != nil {
		return nil, nil, org, err
	}

	var expansions []review.ScopeExpansion
	if journal != nil {
		if expansions, err = journal.ScopeExpansions(); err != nil {
			return nil, nil, org, err
		}
	}

	nodes, edges := viz.CorrelationGraph(org, report, expansions)
	return nodes, edges, org, nil
}

// registrantOrganization returns the organization a domain's registration
// names as its registrant (FQDN --registration--> DomainRecord
// --registrant_contact--> ContactRecord --organization--> Organization), or,
// when none does, the one publishing the domain as its official website.
func registrantOrganization(ctx context.Context, g graph.Graph, domain graph.Asset) (graph.Asset, error) {
	ids := []string{domain.ID}
	for _, label := range []string{"registration", "registrant_contact", "organization"} {
		var next []string
		for _, id := range ids {
			rels, err := g.Edges(ctx, id, "out", label, time.Time{})
			if err != nil {
				continue
			}
			for _, r := range rels {
				next = append(next, r.ToID)
			}
		}
		ids = next
	}
	for _, id := range ids {
		if a, err := g.GetAsset(ctx, id); err == nil && a.Type == "Organization" {
			return a, nil
		}
	}
	// a redacted registrant names no organization; the organization that
	// publishes the domain as its official website still does
	if ties := lens.WebsiteOrganizations(ctx, g, domain); len(ties) > 0 {
		return ties[0].Org, nil
	}

	return graph.Asset{}, fmt.Errorf("no registrant organization, and none publishing it as its official website, "+
		"is stored for %s; name the organization instead", graph.AssetLabel(domain))
}

// visualizeCapability is the read-only drawing tool; links is nil without an
// HTTP server to serve drawings, and journal is nil without a review
// journal.
func visualizeCapability(runner ai.ToolRunner, links *VizLinks, journal *review.Journal) capability {
	desc := "Draw a domain or organization as a Mermaid diagram. view footprint (the default) draws what it " +
		"controls: assets grouped by type with counts and the relations joining them, and every asset when " +
		"there are few. view correlation draws the horizontal correlation of its organization: the domains " +
		"in scope, admitted by scope expansion, left for review and rejected, each tied to the organization " +
		"by the signals that found it. view infrastructure draws where its names are hosted: the names, " +
		"the aliases they follow, their addresses, the networks and autonomous systems holding those and " +
		"the parties holding the networks, colored by party. Show the mermaid text to the user in a " +
		"mermaid code block."
	if links != nil {
		desc += " Also returns links, valid for an hour, to interactive 2D and 3D pages and to the drawing as " +
			"graph JSON, Cytoscape JSON, GraphML, Graphviz DOT and GEXF files."
	}

	return capability{tier: tierRead, tool: &mcp.Tool{Name: ToolVisualize, Title: "Draw an Amass footprint, correlation or infrastructure",
		Description: desc,
		InputSchema: map[string]any{"type": "object", "required": []string{"subject"}, "additionalProperties": false,
			"properties": map[string]any{
				"subject": map[string]any{"type": "string",
					"description": "A domain such as example.com, or an organization's name"},
				"view": map[string]any{"type": "string", "enum": vizViews,
					"description": "footprint (default): what the subject controls; correlation: the domains " +
						"tied to its organization, by ring and signal; infrastructure: where its names are " +
						"hosted, by layer and party"}}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct{ Subject, View string }
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				if err := json.Unmarshal(req.Params.Arguments, &a); err != nil {
					return errorResult(err), nil
				}
			}
			if a.View == "" {
				a.View = ViewFootprint
			}
			if !slices.Contains(vizViews, a.View) {
				return errorResult(fmt.Errorf("view is one of %s", strings.Join(vizViews, ", "))), nil
			}

			ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(ctx, journal.AdmittedDomains()),
				journal.UnvettedDomains()), 2*time.Minute)
			defer cancel()
			d, err := drawSubject(ctx, runner, journal, a.Subject, a.View)
			if err != nil {
				return errorResult(err), nil
			}

			out := map[string]any{"view": a.View}
			switch a.View {
			case ViewInfrastructure:
				layers := map[string]int{}
				for _, n := range d.nodes {
					layers[n.Layer]++
				}
				out["subject"], out["layers"] = graph.AssetLabel(d.network.Root), layers
				out["resolved"], out["aliased"], out["unresolved"] = d.network.Resolved, d.network.Aliased,
					d.network.Unresolved
				out["mermaid"] = viz.MermaidInfrastructure(d.network)
				if d.network.Truncated {
					out["partial"] = d.network.Reason
				}
			case ViewCorrelation:
				rings := map[string]int{}
				for _, n := range d.nodes[1:] {
					rings[n.Ring]++
				}
				out["organization"], out["domains"], out["rings"] = graph.AssetLabel(d.org), len(d.nodes)-1, rings
				out["mermaid"] = viz.MermaidCorrelation(d.nodes, d.edges)
				if journal == nil {
					out["note"] = "no review journal is configured: only the domains the related-domains lens " +
						"finds are drawn, as candidates"
				}
			default:
				out["subject"], out["assets"], out["relations"] = graph.AssetLabel(d.footprint.Root), len(d.nodes),
					len(d.edges)
				out["mermaid"] = viz.MermaidSummary(d.nodes, d.edges)
				if detail := viz.MermaidDetail(d.nodes, d.edges, vizDetailNodes); detail != "" {
					out["mermaid_detail"] = detail
				}
				if d.footprint.Truncated {
					out["partial"] = d.footprint.Reason
				}
			}
			if links != nil {
				if link, err := links.New(a.Subject, a.View, &d); err == nil {
					out["interactive_url"] = link
					out["page_2d_url"] = link + "?view=2d"
					out["page_3d_url"] = link + "?view=3d"
					out["gexf_url"] = link + ".gexf"
					out["downloads"] = map[string]string{"graph_json": link + ".json",
						"cytoscape": link + ".cyjs", "graphml": link + ".graphml", "dot": link + ".dot",
						"gexf": link + ".gexf"}
				}
			}

			return jsonResult(out), nil
		},
	}
}
