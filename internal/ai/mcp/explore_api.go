// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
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
	return explore.Explorer{Graph: v.Runner.Graph, Schema: v.Runner.Catalog}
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
//	owners     ?ids=a,b   who owns each asset, and how
//	search     ?q=&types=a,b
//	footprint  ?id=&limit=   what an asset controls, from the controlled lens
//	correlation ?id=   the domains of an asset's organization, by ring and signal
//	infrastructure ?id=   where an asset's names are hosted, by layer and party
//	export     POST   what the explorer shows, written as a file (serveExport)
func (v *VizLinks) serveExplore(w http.ResponseWriter, r *http.Request, l vizLink, request string) {
	if request == "export" {
		v.serveExport(w, r)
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
		a, err = resolveSubject(ctx, v.Runner.Graph, l.subject)
		out = explore.NodeOf(a)
	case "summary":
		out, err = e.Summary(ctx)
	case "neighbors":
		nq := explore.NeighborQuery{ID: q.Get("id"), Direction: q.Get("direction"), Types: commaList(q.Get("types")),
			Labels: commaList(q.Get("labels"))}
		if nq.Offset, err = optionalInt(q.Get("offset")); err == nil {
			if nq.Limit, err = optionalInt(q.Get("limit")); err == nil {
				out, err = e.Neighbors(ctx, nq)
			}
		}
	case "asset":
		out, err = e.Detail(ctx, q.Get("id"))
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
	case "infrastructure":
		fctx, fcancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(r.Context(),
			v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), footprintTimeout)
		defer fcancel()
		if q.Get("id") == "" {
			err = errors.New("an asset ID is required")
		} else {
			out, err = v.infrastructureOverlay(fctx, q.Get("id"))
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
	return graph.Asset{}, hits[:min(len(hits), maxExploreCandidates)], nil
}
