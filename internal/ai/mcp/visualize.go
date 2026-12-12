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
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/explore"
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
	// vizLinkTTL is how long a link lives: long enough to explore.
	vizLinkTTL    = 8 * time.Hour
	vizLinkPrefix = "/viz/"
	maxVizLinks   = 128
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
	// ViewExplore names the explorer page (?view=explore), which every link
	// opens by default: a window of the whole graph, starting at the
	// subject, that the user moves through.
	ViewExplore = "explore"
	// ViewNeighbors is what a subject that is neither a domain nor an
	// organization (a person, a street address, a phone number) is drawn
	// as: the assets next to it.
	ViewNeighbors = "neighbors"
)

// vizViews are the views the visualize tool draws.
var vizViews = []string{ViewFootprint, ViewCorrelation, ViewInfrastructure}

// vizDownload is a file the explorer exports, by its suffix.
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
	// Operator decides the proposals a user confirms in the explorer, for
	// links drawn through the operator's connection; nil in read-only mode.
	Operator *Operator

	mu    sync.Mutex
	links map[string]vizLink
}

type vizLink struct {
	subject string
	view    string
	expires time.Time
	// drawing is what the visualize call drew, which the link serves as
	// files by suffix (.json, .cyjs, .graphml, .dot, .gexf); nil for a link
	// that only opens the explorer
	drawing *drawing
	// review is set for a link drawn through the operator's connection,
	// whose explorer may decide proposals (serveDecide)
	review bool
}

func (v *VizLinks) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}

	return time.Now()
}

// New issues a link that opens the explorer at a subject.
func (v *VizLinks) New(subject, view string) (string, error) {
	return v.NewDrawing(subject, view, nil)
}

// NewDrawing issues a link that opens the explorer at a subject and serves
// a drawing of it as files.
func (v *VizLinks) NewDrawing(subject, view string, d *drawing) (string, error) {
	return v.newLink(subject, view, d, false)
}

// newLink issues a link; review lets its explorer decide proposals, for a
// link drawn through the operator's connection.
func (v *VizLinks) newLink(subject, view string, d *drawing, review bool) (string, error) {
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

	v.links[id] = vizLink{subject: subject, view: view, expires: v.now().Add(vizLinkTTL), drawing: d, review: review}
	return strings.TrimSuffix(v.BaseURL, "/") + vizLinkPrefix + id, nil
}

// ServeHTTP renders a link: the explorer, starting at the link's subject,
// with its files (/static/) and requests (/api/); or the drawing the
// visualize call made, as a file by its suffix (.json, .cyjs, .graphml,
// .dot, .gexf).
func (v *VizLinks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// only an export, a decision and an owner lookup, from the explorer on
	// this origin, are posted
	posted := r.Method == http.MethodPost && slices.ContainsFunc([]string{"export", "decide", "train",
		"classify_names", "lookup"}, func(request string) bool { return strings.HasSuffix(r.URL.Path, exploreAPIPath+request) })
	if (r.Method != http.MethodGet && !posted) || !validOrigin(r) {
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
	if link, name, ok := strings.Cut(id, explorerStaticPath); ok {
		v.mu.Lock()
		_, found := v.links[link]
		v.mu.Unlock()
		data, ctype, known := viz.ExplorerFile(name)
		if !found || !known {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(data)
		return
	}
	// a link opens the explorer, or serves its drawing as a file by suffix
	ext := path.Ext(id)
	download, isFile := vizDownloads[ext]
	if ext != "" && !isFile {
		http.Error(w, "no such drawing format", http.StatusNotFound)
		return
	}
	id = strings.TrimSuffix(id, ext)
	if page := r.URL.Query().Get("view"); page != "" && page != ViewExplore {
		http.Error(w, "a link opens the explorer", http.StatusBadRequest)
		return
	}
	v.mu.Lock()
	l, ok := v.links[id]
	v.mu.Unlock()
	if !ok || v.now().After(l.expires) {
		http.Error(w, "this link has expired; ask your assistant for a new one", http.StatusNotFound)
		return
	}
	if isFile {
		if l.drawing == nil {
			http.Error(w, "this link has no drawing; export files from the explorer's panel", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", download.contentType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+download.file+`"`)
		_ = download.write(w, l.drawing.nodes, l.drawing.edges)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", viz.ExplorerPolicy())
	_ = viz.WriteExplorer(w, vizLinkPrefix+id)
}

// viewHash opens the explorer on a view: the footprint fills it with what
// the subject controls, the correlation adds its organization's related
// domains, and the infrastructure fills it with where its names are hosted,
// in layers. The neighbours view is the explorer as it opens.
func viewHash(id, view string) string {
	q := url.Values{}
	q.Set("focus", id)
	switch view {
	case ViewFootprint:
		q.Set("fill", "footprint")
	case ViewCorrelation:
		q.Set("ov", "domains")
		q.Set("layout", "radial")
	case ViewInfrastructure:
		q.Set("fill", "infrastructure")
		q.Set("layout", "layers")
	default:
		return ""
	}
	return "#" + q.Encode()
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
	// more counts the neighbours a neighbourhood drawing leaves out.
	more int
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

// drawNeighbors draws an asset with the assets next to it, the first
// vizDetailNodes of them.
func drawNeighbors(ctx context.Context, runner ai.ToolRunner, root graph.Asset) (drawing, error) {
	page, err := explore.Explorer{Graph: runner.Graph, Schema: runner.Catalog}.Neighbors(ctx,
		explore.NeighborQuery{ID: root.ID, Limit: vizDetailNodes})
	if err != nil {
		return drawing{}, err
	}

	index := map[string]int{root.ID: 0}
	nodes := []viz.Node{{ID: 0, Type: root.Type, Label: graph.AssetLabel(root), Title: root.Type}}
	for _, n := range page.Nodes {
		index[n.ID] = len(nodes)
		nodes = append(nodes, viz.Node{ID: len(nodes), Type: n.Type, Label: n.Label, Title: n.Type})
	}
	var edges []viz.Edge
	for _, e := range page.Edges {
		from, okf := index[e.From]
		to, okt := index[e.To]
		if okf && okt {
			edges = append(edges, viz.Edge{From: from, To: to, Label: e.Label})
		}
	}
	return drawing{nodes: nodes, edges: edges, title: "neighbourhood of " + graph.AssetLabel(root),
		more: page.Total - len(page.Nodes)}, nil
}

// resolveSubject finds the asset a user names: an asset by its ID, a domain
// or an organization.
func resolveSubject(ctx context.Context, g graph.Graph, subject string) (graph.Asset, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return graph.Asset{}, errors.New("a subject (a domain or an organization's name) is required")
	}
	if a, err := g.GetAsset(ctx, subject); err == nil {
		return a, nil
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
	org, report, expansions, err := correlationReport(ctx, runner, journal, subject)
	if err != nil {
		return nil, nil, org, err
	}
	nodes, edges := viz.CorrelationGraph(org, report, expansions)
	return nodes, edges, org, nil
}

// subjectOrganization is the organization a subject stands for: the
// subject itself, or the organization registering a domain (its registered
// domain then given as own, the domain the organization is known by).
func subjectOrganization(ctx context.Context, g graph.Graph, subject string) (graph.Asset, []string, error) {
	root, err := resolveSubject(ctx, g, subject)
	if err != nil {
		return graph.Asset{}, nil, err
	}
	if root.Type == "Organization" {
		return root, nil, nil
	}
	domain := graph.ContentString(root, "name")
	if apex := graph.RegisteredDomain(domain); apex != "" && apex != domain {
		if a, err := resolveSubject(ctx, g, apex); err == nil {
			root, domain = a, apex
		}
	}
	org, err := registrantOrganization(ctx, g, root)
	if err != nil {
		return graph.Asset{}, nil, err
	}
	return org, []string{domain}, nil
}

// correlationReport runs the horizontal lens for a subject's organization,
// with the scope expansions the review journal holds.
func correlationReport(ctx context.Context, runner ai.ToolRunner, journal *review.Journal, subject string) (graph.Asset,
	lens.RelatedDomainsReport, []review.ScopeExpansion, error) {
	if runner.Graph == nil || runner.Catalog == nil {
		return graph.Asset{}, lens.RelatedDomainsReport{}, nil, errors.New("no database is configured")
	}
	org, own, err := subjectOrganization(ctx, runner.Graph, subject)
	if err != nil {
		return graph.Asset{}, lens.RelatedDomainsReport{}, nil, err
	}

	var report lens.RelatedDomainsReport
	if own != nil {
		report, err = lens.FindRelatedDomainsAnchored(ctx, runner.Graph, runner.Catalog, org.ID, own)
	} else {
		report, err = lens.FindRelatedDomains(ctx, runner.Graph, runner.Catalog, org.ID)
	}
	if err != nil {
		return org, report, nil, err
	}

	var expansions []review.ScopeExpansion
	if journal != nil {
		if expansions, err = journal.ScopeExpansions(); err != nil {
			return org, report, nil, err
		}
	}
	return org, report, expansions, nil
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
func visualizeCapability(runner ai.ToolRunner, links *VizLinks, journal *review.Journal, decide bool) capability {
	desc := "Draw any stored asset as a Mermaid diagram, and, from the HTTP server, open the graph explorer at it. " +
		"subject is an asset's ID, a domain, an organization's name, or any text a stored asset holds (a person's " +
		"name, a street address, a phone number); when it names several assets, they are listed to choose from " +
		"by ID. A subject that is neither a domain nor an organization is drawn with the assets next to it. " +
		"For a domain or an organization, view footprint (the default) draws what it " +
		"controls: assets grouped by type with counts and the relations joining them, and every asset when " +
		"there are few. view correlation draws the horizontal correlation of its organization: the domains " +
		"in scope, admitted by scope expansion, left for review and rejected, each tied to the organization " +
		"by the signals that found it. view infrastructure draws where its names are hosted: the names, " +
		"the aliases they follow, their addresses, the networks and autonomous systems holding those and " +
		"the parties holding the networks, colored by party. Show the mermaid text to the user in a " +
		"mermaid code block."
	if links != nil {
		desc += " Also returns interactive_url, valid for eight hours, the graph explorer starting at the " +
			"subject, for the user to travel through the whole graph in a browser: a window of it at a time, " +
			"with every asset type and relation, each asset's properties, evidence and sources, and who owns " +
			"each asset, in 2D or 3D, with the footprint, correlation and infrastructure views, the signals, " +
			"the proposals awaiting review and the attack paths as choices; it opens on the view asked for. " +
			"Also returns downloads: the drawing as graph JSON, Cytoscape JSON, GraphML, Graphviz DOT and GEXF " +
			"files for other tools. The explorer shows every view from one link: give the user one link per " +
			"answer, not one for each view."
	}

	return capability{tier: tierRead, tool: &mcp.Tool{Name: ToolVisualize, Title: "Draw an Amass footprint, correlation or infrastructure",
		Description: desc,
		InputSchema: map[string]any{"type": "object", "required": []string{"subject"}, "additionalProperties": false,
			"properties": map[string]any{
				"subject": map[string]any{"type": "string",
					"description": "An asset's ID, a domain such as example.com, an organization's name, or " +
						"text a stored asset holds"},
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
			askedView := a.View != ""
			if !askedView {
				a.View = ViewFootprint
			}
			if !slices.Contains(vizViews, a.View) {
				return errorResult(fmt.Errorf("view is one of %s", strings.Join(vizViews, ", "))), nil
			}

			ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(ctx, journal.AdmittedDomains()),
				journal.UnvettedDomains()), 2*time.Minute)
			defer cancel()
			start, candidates, err := findStart(ctx, runner, a.Subject)
			if err != nil {
				return errorResult(err), nil
			}
			if len(candidates) > 0 {
				return jsonResult(map[string]any{"candidates": candidates,
					"next": "Several assets match; ask the user which one, then call visualize with its id."}), nil
			}

			var d drawing
			if start.Type == "FQDN" || start.Type == "Organization" {
				d, err = drawSubject(ctx, runner, journal, start.ID, a.View)
			} else if askedView {
				err = fmt.Errorf("the %s view draws a domain or an organization, and %s is a %s; call visualize "+
					"without a view to draw the assets next to it", a.View, graph.AssetLabel(start), start.Type)
			} else {
				a.View = ViewNeighbors
				d, err = drawNeighbors(ctx, runner, start)
			}
			if err != nil {
				return errorResult(err), nil
			}

			out := map[string]any{"view": a.View}
			switch a.View {
			case ViewNeighbors:
				out["subject"], out["type"], out["assets"], out["relations"] = graph.AssetLabel(start), start.Type,
					len(d.nodes), len(d.edges)
				out["mermaid"] = viz.MermaidDetail(d.nodes, d.edges, len(d.nodes))
				if d.more > 0 {
					out["partial"] = fmt.Sprintf("%d more neighbours are not drawn; the explorer shows them", d.more)
				}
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
				if link, err := links.newLink(start.ID, a.View, &d, decide); err == nil {
					// the explorer opens on the view drawn; the drawing is
					// also served as files for other tools
					out["interactive_url"] = link + viewHash(start.ID, a.View)
					out["downloads"] = map[string]string{"graph_json": link + ".json", "cytoscape": link + ".cyjs",
						"graphml": link + ".graphml", "dot": link + ".dot", "gexf": link + ".gexf"}
				}
			}

			return jsonResult(out), nil
		},
	}
}
