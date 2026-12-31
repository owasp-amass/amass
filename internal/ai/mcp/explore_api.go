// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// exploreTimeout bounds one request of the explorer, and footprintTimeout
// a footprint or a correlation, which walk all an asset controls or all its
// organization's domains.
const (
	exploreTimeout   = time.Minute
	footprintTimeout = 2 * time.Minute
)

// exploreAPIPath separates a drawing link from its explorer requests:
// /viz/<link>/api/<request>.
const exploreAPIPath = "/api/"

// explorerStaticPath is where a link serves the explorer page's script,
// styles and library: /viz/<link>/static/<file>.
const explorerStaticPath = "/static/"

// explorer answers a drawing link's explorer requests from the link's
// database.
func (v *VizLinks) explorer() explore.Explorer {
	return explore.Explorer{Graph: v.Runner.Graph, Schema: v.Runner.Catalog, Screenshots: v.Screenshots}
}

// searchFieldsOf are the fields a search reads, by asset type.
func searchFieldsOf(catalog graph.SchemaCatalog) []graph.AssetSearchSchema {
	if c, ok := catalog.(graph.AssetSearchCatalog); ok {
		return c.SearchFields()
	}
	return oamrepo.Catalog{}.SearchFields()
}

// serveExplore answers one explorer request of a valid link, as JSON:
//
//	start      the asset the link was drawn for, where the explorer begins
//	summary    every asset type and relation label, counted
//	neighbors  ?id=&direction=&types=a,b&labels=a,b&offset=&limit=
//	asset      ?id=   everything the database holds about one asset
//	relation   ?id=&from=&label=   everything the database holds about one relation
//	owners     ?ids=a,b   who owns each asset, and how
//	search     ?q=&types=a,b
//	footprint  ?id=&limit=   what an asset controls, from the controlled lens
//	correlation ?id=   the domains of an asset's organization, by ring and signal
//	infrastructure ?id=   where an asset's names are hosted, by layer and party
//	address    ?id=   what is at a street address: its position, the
//	           organizations listed at it, and their websites (lens.AtAddress)
//	signals    ?id=&family=   one family of signals for an asset's organization:
//	           ownership, domains or networks (signalOverlay)
//	signal_catalog   every signal, with what it finds and why it counts
//	attack_paths ?id=   the attack paths of an organization or a domain (attack.Plan)
//	proposals  the proposals awaiting a decision, with the assets each is about
//	proposal   ?id=   one proposal in full, as the user is shown it to decide
//	named      ?name=   the stored asset a report names (attack.Named)
//	evidence   ?root=&paths=a~b,c   the assets of the paths, what joins them, and
//	           what leads to them from the root (evidence)
//	asset_findings ?id=&read=   the problems found on an asset; read looks for them
//	proposals_alike   ?ids=   why the proposals listed together were made, as one
//	links      POST   the relations that join the drawn assets (serveLinks)
//	export     POST   what the explorer shows, written as a file (serveExport)
//	review     whether the link may decide proposals, and why not
//	confirm    ?id=&decision=&as=&name=&only=   the question a decision asks
//	decide     POST   the decisions the user confirmed (serveDecide)
//	train      POST   train the name-kind classifier (serveTrain)
//	classify_names POST   the classifier decides the pending names it is sure of
//	dashboard  what the web interface's Dashboard shows (webDashboard)
//	names_by_run ?target=   how many host names each enumeration of a target stored first
//	run_changes ?id=   what a finished enumeration found new, and what it did not see
//	run_scope  ?id=   a running enumeration's scope, and why each entry is in it
//	config_form   the settings of a configuration, in groups, for the Settings page
//	config_files  the saved configurations, and whether they can be saved
//	config     ?name= or ?example=   one configuration, its passwords hidden
//	config_edit   POST   changes a draft's settings in its text (serveConfigEdit)
//	config_save   POST   saves a draft the user confirmed (serveConfigSave)
//	reports    the reports of the Reports page, in the order of its menu
//	report     ?name=&subject=[&other=]   one report of a subject, as tables
//	assets     ?subject=   what a subject holds, by kind, for the Assets page
//	run_found  ?id=   what a running enumeration has stored first so far
//	exports    the files the Exports page makes, and the deliveries configured
//	export_file   ?name=&subject=[&choices]   one file, as its command writes it
//	deliver    POST   previews the deliveries, or runs them once confirmed (serveDeliver)
//	sources    the data sources that need credentials, and which have them
//	key_remove    POST   removes a source's credentials once confirmed (serveKeyRemove)
//	tool       POST   a page calls one of the MCP tools (serveTool)
func (v *VizLinks) serveExplore(w http.ResponseWriter, r *http.Request, l vizLink, request string) {
	switch request {
	case "export":
		v.serveExport(w, r)
		return
	case "links":
		v.serveLinks(w, r)
		return
	case "decide":
		v.serveDecide(w, r, l)
		return
	case "train":
		v.serveTrain(w, r, l)
		return
	case "classify_names":
		v.serveClassifyNames(w, r, l)
		return
	case "lookup":
		v.serveLookup(w, r, l)
		return
	case "screenshot":
		v.serveScreenshot(w, r)
		return
	case "tool":
		v.serveTool(w, r, l)
		return
	case "deliver":
		v.serveDeliver(w, r, l)
		return
	case "key_remove":
		v.serveKeyRemove(w, r, l)
		return
	case "config_edit":
		v.serveConfigEdit(w, r)
		return
	case "config_save":
		v.serveConfigSave(w, r, l)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "not allowed", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	if v.Runner.Graph == nil {
		writeExploreError(w, http.StatusServiceUnavailable, errors.New("no database is configured"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), exploreTimeout)
	defer cancel()
	q := r.URL.Query()
	e := v.explorer()

	var out any
	var err error
	switch request {
	case "start":
		var a graph.Asset
		if l.subject == "" {
			a, err = v.graphStart(ctx, l)
		} else {
			a, err = resolveSubject(ctx, v.Runner.Graph, l.subject)
		}
		out = explore.NodeOf(a)
	case "dashboard":
		out, err = v.webDashboard(ctx, l)
	case "names_by_run":
		out, err = v.webNamesByRun(ctx, l, q.Get("target"))
	case "config_form":
		out, err = webConfigForm()
	case "config_files":
		out, err = v.webConfigFiles(l)
	case "config":
		out, err = v.webConfig(q.Get("name"), q.Get("example"))
	case "exports":
		out, err = v.webExports(l)
	case "sources":
		out, err = v.webSources(l)
	case "run_found":
		out, err = v.webRunFound(r.Context(), l, q.Get("id"))
	case "run_changes":
		fctx, fcancel := context.WithTimeout(r.Context(), footprintTimeout)
		defer fcancel()
		out, err = v.webRunChanges(fctx, l, q.Get("id"))
	case "run_scope":
		out, err = v.webRunScope(ctx, l, q.Get("id"))
	case "reports", "report", "assets", "export_file":
		out, err = v.webReports(r.Context(), l, request, q)
	case "summary":
		// with the colors of the types, the same in the explorer as in
		// every other drawing
		var s explore.Summary
		if s, err = e.Summary(ctx); err == nil {
			out = struct {
				explore.Summary
				Colors map[string]string `json:"colors"`
			}{s, viz.TypeColors()}
		}
	case "neighbors":
		nq := explore.NeighborQuery{ID: q.Get("id"), Direction: q.Get("direction"), Types: commaList(q.Get("types")),
			Labels: commaList(q.Get("labels"))}
		if nq.Offset, err = optionalInt(q.Get("offset")); err == nil {
			if nq.Limit, err = optionalInt(q.Get("limit")); err == nil {
				out, err = e.Neighbors(ctx, nq)
			}
		}
	case "asset":
		var d explore.AssetDetail
		d, err = e.Detail(ctx, q.Get("id"))
		out = assetAnswer{d, v.askedAbout(ctx, d)}
	case "relation":
		out, err = e.Relation(ctx, q.Get("id"), q.Get("from"), q.Get("label"))
	case "owners":
		out, err = e.Owners(ctx, commaList(q.Get("ids")))
	case "footprint":
		// the lens counts the domains the review admitted as the
		// organization's, as visualize does
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		var limit int
		if limit, err = optionalInt(q.Get("limit")); err == nil {
			out, err = e.Footprint(fctx, q.Get("id"), limit)
		}
	case "correlation":
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = v.correlationOverlay(fctx, q.Get("id"))
		}
	case "signals":
		// a lens over the organization's whole footprint takes as long as a
		// footprint
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = v.signalOverlay(fctx, q.Get("id"), q.Get("family"))
		}
	case "signal_catalog":
		out = signalCatalog()
	case "chart_kinds":
		out = chartKinds()
	case "chart":
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = v.chartOverlay(fctx, q.Get("id"), q.Get("kind"))
		}
	case "attack_paths":
		actx, acancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), attackTimeout)
		defer acancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = v.attackOverlay(actx, q.Get("id"))
		}
	case "proposals":
		out, err = v.proposalsOverlay(ctx)
	case "proposal":
		out, err = v.proposalOverlayDetail(ctx, q.Get("id"))
	case "named":
		out, err = v.assetNamed(ctx, q.Get("name"))
	case "evidence":
		out, err = v.evidence(ctx, q.Get("root"), q.Get("paths"))
	case "asset_findings":
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), attackTimeout)
		defer fcancel()
		out, err = v.assetFindings(fctx, q.Get("id"), q.Get("read") == "true")
	case "proposals_alike":
		out, err = v.alikeDetail(ctx, commaList(q.Get("ids")))
	case "review":
		out = v.reviewStatus(l)
	case "confirm":
		out, err = v.confirmDecision(ctx, exploreDecision{ID: q.Get("id"), Decision: q.Get("decision"),
			As: q.Get("as"), Name: q.Get("name"), Only: q.Get("only") == "true", Under: q.Get("under")})
	case "infrastructure":
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			var limit int
			if limit, err = optionalInt(q.Get("limit")); err == nil {
				out, err = v.infrastructureOverlay(fctx, q.Get("id"), limit)
			}
		}
	case "address":
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = e.Address(ctx, q.Get("id"))
		}
	case "search":
		out, err = e.Search(ctx, q.Get("q"), commaList(q.Get("types")), searchFieldsOf(v.Runner.Catalog))
	default:
		writeExploreError(w, http.StatusNotFound, errors.New("no such explorer request"))
		return
	}
	if err != nil {
		writeExploreError(w, http.StatusBadRequest, err)
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func writeExploreError(w http.ResponseWriter, status int, err error) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// commaList splits a comma-separated parameter, empty items left out.
func commaList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// optionalInt reads a whole number parameter, 0 when absent.
func optionalInt(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, errors.New("a whole number is expected: " + s)
	}
	return n, nil
}

// maxExploreCandidates is the most assets visualize lists when its subject
// names several.
const maxExploreCandidates = 10

// findStart finds the asset a subject names: the asset with the ID, the
// domain or organization named, or the one asset whose searchable fields hold
// the text (a person's name, a street address, a phone number). Several such
// assets are returned as candidates to choose from. A subject nothing names
// fails with the reason the domain or organization lookup gave.
func findStart(ctx context.Context, runner ai.ToolRunner, subject string) (graph.Asset, []explore.SearchHit, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return graph.Asset{}, nil, errors.New("a subject is required: an asset's ID, a domain, an organization's " +
			"name or other text an asset holds")
	}
	if runner.Graph == nil {
		return graph.Asset{}, nil, errors.New("no database is configured")
	}
	a, lookupErr := resolveSubject(ctx, runner.Graph, subject)
	if lookupErr == nil {
		return a, nil, nil
	}

	e := explore.Explorer{Graph: runner.Graph, Schema: runner.Catalog}
	hits, err := e.Search(ctx, subject, nil, searchFieldsOf(runner.Catalog))
	if err != nil || len(hits) == 0 {
		return graph.Asset{}, nil, lookupErr
	}
	if len(hits) == 1 {
		a, err := e.Asset(ctx, hits[0].ID)
		return a, nil, err
	}
	// a name written as the subject is wins over text that only holds it:
	// "Utica University" is the organization, not an account or a file
	// that names it
	rankHits(hits, subject)
	if exact := exactHits(hits, subject); len(exact) == 1 {
		a, err := e.Asset(ctx, exact[0].ID)
		return a, nil, err
	}
	return graph.Asset{}, hits[:min(len(hits), maxExploreCandidates)], nil
}

// startTypes rank the kinds of asset a subject most likely means, first
// first; any other type comes after them.
var startTypes = []string{"Organization", "FQDN", "Person", "Phone", "StreetAddress", "Netblock", "IPAddress",
	"AutonomousSystem"}

// exactHits are the hits whose name is the subject, ignoring case, of the
// types a subject most likely means when there are any, else of any type.
func exactHits(hits []explore.SearchHit, subject string) []explore.SearchHit {
	var preferred, all []explore.SearchHit
	for _, h := range hits {
		if !strings.EqualFold(strings.TrimSpace(h.Label), strings.TrimSpace(subject)) {
			continue
		}
		all = append(all, h)
		if slices.Contains(startTypes[:2], h.Type) {
			preferred = append(preferred, h)
		}
	}
	if len(preferred) > 0 {
		return preferred
	}
	return all
}

// rankHits orders the candidates: a name that is the subject first, then by
// how likely the type is meant, then by name.
func rankHits(hits []explore.SearchHit, subject string) {
	rank := func(h explore.SearchHit) (int, int) {
		exact := 1
		if strings.EqualFold(strings.TrimSpace(h.Label), strings.TrimSpace(subject)) {
			exact = 0
		}
		t := slices.Index(startTypes, h.Type)
		if t < 0 {
			t = len(startTypes)
		}
		return exact, t
	}
	sort.SliceStable(hits, func(i, j int) bool {
		ei, ti := rank(hits[i])
		ej, tj := rank(hits[j])
		if ei != ej {
			return ei < ej
		}
		if ti != tj {
			return ti < tj
		}
		return hits[i].Label < hits[j].Label
	})
}
