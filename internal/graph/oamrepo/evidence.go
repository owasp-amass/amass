// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// Evidence returns up to limit of the properties stored on an asset, the
// most recently seen first. An ID that is a relation's gives the relation's.
func (a Adapter) Evidence(ctx context.Context, id string, limit int) ([]graph.Evidence, error) {
	defer a.Stats.record("Evidence", time.Now())

	reader, batch := a.Repo.(repository.EntityBatchReader)
	if batch {
		// one read answers for an asset that has any; the rest find out what
		// the ID is
		if tags, err := reader.ReadTagsForEntities(ctx, []string{id}); err == nil && len(tags[id]) > 0 {
			return a.entityEvidence(id, tags[id], limit), nil
		}
	}

	if ent, err := a.Repo.FindEntityById(ctx, id); err == nil {
		tags, err := a.Repo.FindEntityTags(ctx, ent, time.Time{})
		if err != nil && !emptyTagLookup(err) {
			return nil, err
		}
		return a.entityEvidence(id, tags, limit), nil
	}

	edge, err := a.Repo.FindEdgeById(ctx, id)
	if err != nil {
		return nil, err
	}
	return a.edgeEvidence(ctx, edge, limit)
}

// EvidenceForAssets returns, by asset, what Evidence returns for each: in
// one query per batch when the repository reads many entities' tags at
// once, otherwise one Evidence read per asset. An asset with no properties
// is absent.
func (a Adapter) EvidenceForAssets(ctx context.Context, ids []string, limit int) (map[string][]graph.Evidence, error) {
	if a.Repo == nil {
		return nil, errors.New("missing OAM repository")
	}

	out := make(map[string][]graph.Evidence, len(ids))
	reader, ok := a.Repo.(repository.EntityBatchReader)
	if !ok {
		for _, id := range ids {
			ev, err := a.Evidence(ctx, id, limit)
			if err != nil {
				return nil, err
			}
			if len(ev) > 0 {
				out[id] = ev
			}
		}
		return out, nil
	}

	defer a.Stats.record("EvidenceForAssets", time.Now())
	for chunk := range slices.Chunk(ids, maxBatchIDs) {
		read, err := reader.ReadTagsForEntities(ctx, chunk)
		if err != nil {
			return nil, err
		}
		for id, tags := range read {
			out[id] = a.entityEvidence(id, tags, limit)
		}
	}
	return out, nil
}

var _ graph.EvidenceBatchReader = Adapter{}

// EdgeEvidence always queries the relation namespace. Entity and edge
// identifiers may be identical; a generic FindEntityById-first lookup cannot
// safely be used for source-level relationship attribution.
func (a Adapter) EdgeEvidence(ctx context.Context, id string, limit int) ([]graph.Evidence, error) {
	if a.Repo == nil {
		return nil, errors.New("missing OAM repository")
	}
	if id == "" || limit < 1 || limit > 500 {
		return nil, errors.New("invalid edge evidence query or limit")
	}

	edge, err := a.Repo.FindEdgeById(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("resolve exact edge for evidence: %w", err)
	}
	return a.edgeEvidence(ctx, edge, limit)
}

var _ graph.EdgeEvidenceReader = Adapter{}

// entityEvidence is an asset's tags as evidence, with document text withheld
// when it must be.
func (a Adapter) entityEvidence(id string, tags []*dbt.EntityTag, limit int) []graph.Evidence {
	out := make([]graph.Evidence, 0, min(len(tags), limit))
	for _, tag := range tags {
		if tag == nil || tag.Property == nil {
			continue
		}
		if len(out) >= limit {
			break
		}

		ev := evidenceOf(id, tag.ID, tag.Property, tag.CreatedAt, tag.LastSeen)
		ev.Property = a.visible(tag.ID, tag.Property)
		out = append(out, ev)
	}

	return out
}

// edgeEvidence reads a relation's tags as evidence.
func (a Adapter) edgeEvidence(ctx context.Context, edge *dbt.Edge, limit int) ([]graph.Evidence, error) {
	tags, err := a.Repo.FindEdgeTags(ctx, edge, time.Time{})
	if err != nil && !emptyTagLookup(err) {
		return nil, fmt.Errorf("read edge %s provenance tags: %w", edge.ID, err)
	}

	out := make([]graph.Evidence, 0, min(len(tags), limit))
	for _, tag := range tags {
		if tag == nil || tag.Property == nil {
			continue
		}
		if len(out) >= limit {
			break
		}

		out = append(out, evidenceOf(edge.ID, tag.ID, tag.Property, tag.CreatedAt, tag.LastSeen))
	}

	return out, nil
}

func evidenceOf(subject, id string, p oam.Property, created, seen time.Time) graph.Evidence {
	return graph.Evidence{ID: id, SubjectID: subject, SourceID: source(p), Collector: PropertySource(p),
		Kind: string(p.PropertyType()), Property: p, LastSeen: seen, CreatedAt: created}
}

// emptyTagLookup recognizes only exact repository-specific empty-result
// messages. Asset Database currently returns ordinary errors for missing
// tags instead of a shared sentinel. Do not treat arbitrary lookup errors
// as absence: storage, authentication, and decoding failures remain fatal.
func emptyTagLookup(err error) bool {
	if err == nil {
		return false
	}
	switch strings.TrimSpace(err.Error()) {
	case "no tags found for edge", // sqlite
		"no tags found for entity", // postgres (edge-tag reader)
		"no edge tags found",       // neo4j
		"no entity tags found",     // neo4j
		"zero tags found":          // neo4j
		return true
	}

	return false
}

// Source identity is only assigned to explicitly typed provenance properties.
// Other properties are evidence but do not establish independent sources.
func source(p oam.Property) string {
	if p.PropertyType() != oam.SourceProperty {
		return ""
	}

	return p.Name()
}

// visible is the property a reader may see: a document text property's value
// is replaced by a marker naming the tag, so each stays distinct and countable,
// when document text is withheld.
func (a Adapter) visible(tagID string, p oam.Property) oam.Property {
	if !a.WithholdDocumentText {
		return p
	}
	sp, ok := p.(*oamgen.SimpleProperty)
	if !ok || !graph.IsDocumentTextProperty(sp.PropertyName) {
		return p
	}
	return &oamgen.SimpleProperty{PropertyName: sp.PropertyName, PropertyValue: graph.WithheldDocumentText(tagID),
		DataSource: sp.DataSource}
}
