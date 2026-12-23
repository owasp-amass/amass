// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

type ToolRunner struct {
	Graph   graph.Graph
	Limits  graph.Limits
	Catalog graph.SchemaCatalog
	// KnownVerification reports whether a TXT record is a verification token
	// the DNS-SD plugin recognizes, for the vendors lens (see VendorOptions).
	KnownVerification func(record string) bool
	// LensLimits bounds the lenses investigations run; zero keeps the
	// lenses' defaults.
	LensLimits lens.LensLimits
	// Attribution, when set, is the trained ownership model. The ownership-gap
	// answer ranks and decides its candidates with it, the same way automatic
	// attribution does; without one, the signal rules decide.
	Attribution review.OwnershipScorer
	// RunNote, when set, says for a subject's name that an enumeration of it
	// is still running or that its latest one ended early, so an answer about
	// it can say its data is unfinished; "" says neither.
	RunNote func(subject string) string
}

func (r ToolRunner) Run(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	if r.Graph == nil {
		return nil, errors.New("graph not configured")
	}
	if err := r.Limits.Validate(); err != nil {
		return nil, err
	}

	// One tool call reads each asset and edge list once, however many of its
	// lenses or steps ask; the next call reads the database afresh.
	r.Graph = graph.Cached(r.Graph)

	var result any
	switch name {
	case "get_asset":
		var a struct {
			ID string `json:"id"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if a.ID == "" {
			return nil, errors.New("id required")
		}

		v, err := r.Graph.GetAsset(ctx, a.ID)
		if err != nil {
			return nil, err
		}

		result = v
		if w := lens.IPWhereaboutsOf(ctx, r.Graph, v); w != nil {
			// an IP address comes with where the sources place it
			result = struct {
				graph.Asset
				Whereabouts *lens.IPWhereabouts `json:"whereabouts"`
			}{v, w}
		} else if d := lens.DeclarationsOf(ctx, r.Graph, v, nil); d != nil {
			// a crawled page comes with what it declares, and an
			// organization with the pages that name it as a subprocessor
			result = struct {
				graph.Asset
				Declared *lens.Declarations `json:"declared"`
			}{v, d}
		}

	case "describe_oam_schema":
		var a struct {
			SourceType string `json:"source_type"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if r.Catalog == nil {
			return nil, errors.New("OAM schema catalog not configured")
		}

		var relations []graph.RelationshipSchema
		for _, rel := range r.Catalog.Relations() {
			if a.SourceType == "" || rel.SourceType == a.SourceType {
				relations = append(relations, rel)
			}
		}

		result = relations

	case "list_asset_fields":
		var a struct{}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}

		catalog, ok := r.Catalog.(graph.AssetSearchCatalog)
		if !ok {
			return nil, errors.New("asset selector catalog unavailable")
		}

		result = catalog.SearchFields()
	case "resolve_asset":
		var request struct {
			graph.AssetSelector
			Limit int `json:"limit"`
		}
		if err := graph.DecodeStrict(args, &request); err != nil {
			return nil, err
		}

		catalog, ok := r.Catalog.(graph.AssetSearchCatalog)
		if !ok {
			return nil, errors.New("asset selector catalog unavailable")
		}
		if err := request.Validate(catalog.SearchFields()); err != nil {
			return nil, err
		}
		if request.Limit == 0 {
			request.Limit = 10
		}
		if request.Limit < 1 || request.Limit > 10 || request.Limit > r.Limits.MaxFind {
			return nil, errors.New("asset lookup limit exceeds policy")
		}

		resolver, ok := r.Graph.(graph.AssetResolver)
		if !ok {
			return nil, errors.New("asset resolver unavailable")
		}

		v, err := resolver.ResolveAsset(ctx, request.AssetSelector, request.Limit)
		if err != nil {
			return nil, err
		}
		if len(v.Candidates) > request.Limit {
			return nil, errors.New("asset resolver exceeded candidate limit")
		}

		result = v
	case "resolve_organization":
		var a struct {
			graph.OrganizationQuery
			Limit int `json:"limit"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		if a.Limit == 0 {
			a.Limit = 10
		}
		if a.Limit < 1 || a.Limit > 10 || a.Limit > r.Limits.MaxFind {
			return nil, errors.New("resolution limit exceeds policy")
		}

		resolver, ok := r.Graph.(graph.OrganizationResolver)
		if !ok {
			return nil, errors.New("graph does not support organization resolution")
		}

		v, err := resolver.ResolveOrganizations(ctx, a.OrganizationQuery, a.Limit)
		if err != nil {
			return nil, err
		}
		if len(v.Candidates) > a.Limit {
			return nil, errors.New("organization resolver exceeded candidate limit")
		}

		result = v
	case "list_assets":
		var a struct {
			Type  string `json:"type"`
			Since string `json:"since"`
			Limit int    `json:"limit"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if a.Type == "" {
			return nil, errors.New("type required")
		}

		since, err := graph.DateSince(a.Since)
		if err != nil {
			return nil, err
		}
		if a.Limit == 0 {
			a.Limit = r.Limits.MaxFind
		}
		if a.Limit < 1 || a.Limit > r.Limits.MaxFind {
			return nil, fmt.Errorf("limit exceeds %d", r.Limits.MaxFind)
		}

		v, err := r.Graph.FindAssets(ctx, a.Type, since, a.Limit)
		if err != nil {
			return nil, err
		}

		result = v
	case "walk_relations":
		var a graph.WalkRequest
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}

		v, err := graph.Walk(ctx, r.Graph, r.Limits, a)
		if err != nil {
			return nil, err
		}

		result = v
	case "diagram_neighbors":
		var a graph.WalkRequest
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}

		v, err := graph.Walk(ctx, r.Graph, r.Limits, a)
		if err != nil {
			return nil, err
		}

		result = map[string]any{"mermaid": Mermaid(v), "truncated": v.Truncated, "reason": v.Reason}
	case "get_relation_evidence":
		var a struct {
			ID    string `json:"id"`
			Limit int    `json:"limit"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if a.ID == "" {
			return nil, errors.New("edge id required")
		}
		if a.Limit == 0 {
			a.Limit = r.Limits.MaxEvidence
		}
		if a.Limit < 1 || a.Limit > r.Limits.MaxEvidence {
			return nil, errors.New("evidence limit exceeds policy")
		}

		reader, ok := r.Graph.(graph.EdgeEvidenceReader)
		if !ok {
			return nil, errors.New("graph adapter lacks explicit edge-evidence support")
		}

		v, err := reader.EdgeEvidence(ctx, a.ID, a.Limit)
		if err != nil {
			return nil, err
		}

		result = v
	case "get_evidence":
		var a struct {
			ID    string `json:"id"`
			Limit int    `json:"limit"`
		}
		if err := graph.DecodeStrict(args, &a); err != nil {
			return nil, err
		}
		if a.ID == "" {
			return nil, errors.New("id required")
		}
		if a.Limit == 0 {
			a.Limit = r.Limits.MaxEvidence
		}
		if a.Limit < 1 || a.Limit > r.Limits.MaxEvidence {
			return nil, errors.New("evidence limit exceeds policy")
		}

		v, err := r.Graph.Evidence(ctx, a.ID, a.Limit)
		if err != nil {
			return nil, err
		}

		result = v
	default:
		return nil, fmt.Errorf("tool %q is not allowed", name)
	}

	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(b) > r.Limits.MaxToolBytes {
		return nil, errors.New("result exceeds tool byte budget; narrow the query")
	}

	return b, nil
}
