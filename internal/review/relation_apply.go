// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"context"
	"errors"
	"fmt"

	"github.com/owasp-amass/amass/v5/internal/lens"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// RelationApplier writes the edge an accepted relation proposal creates.
type RelationApplier interface {
	FindEntityById(ctx context.Context, id string) (*dbt.Entity, error)
	CreateEdge(ctx context.Context, e *dbt.Edge) (*dbt.Edge, error)
	CreateEdgeProperty(ctx context.Context, e *dbt.Edge, p oam.Property) (*dbt.EdgeTag, error)
}

// RelationDeleter removes the edge an applied relation proposal created.
type RelationDeleter interface {
	DeleteEdge(ctx context.Context, id string) error
}

// undoEdge removes an edge whose write could not be completed, when w can
// delete edges (repositories can), and returns what kept it from doing so.
func undoEdge(ctx context.Context, w any, id string) error {
	if d, ok := w.(RelationDeleter); ok {
		return d.DeleteEdge(ctx, id)
	}
	return nil
}

// assetCreator creates the asset a proposal with NewTo adds; assetDeleter
// removes it on undo. Repositories implement both.
type assetCreator interface {
	CreateAsset(ctx context.Context, asset oam.Asset) (*dbt.Entity, error)
}

type assetDeleter interface {
	DeleteEntity(ctx context.Context, id string) error
}

// newAsset returns the OAM asset a proposal's NewTo describes.
func newAsset(n *lens.NewAsset) (oam.Asset, error) {
	switch n.Type {
	case string(oam.Organization):
		return &oamorg.Organization{ID: n.Key, Name: n.Name}, nil
	}
	return nil, fmt.Errorf("a relation proposal cannot create a %s", n.Type)
}

// ApplyRelation creates the proposed From --Label--> To edge, tagged amass-ai
// with the proposal's confidence, and records the apply so it can be undone. It
// is only ever called for a proposal a human has approved.
func ApplyRelation(ctx context.Context, w RelationApplier, j *Journal, p RelationProposal,
	reviewer string) (string, error) {
	if p.FromID == "" || (p.ToID == "" && p.NewTo == nil) || p.Label == "" {
		return "", errors.New("relation proposal needs endpoints and a label")
	}

	from, err := w.FindEntityById(ctx, p.FromID)
	if err != nil || from == nil {
		return "", fmt.Errorf("from asset %s not found: %w", p.FromID, err)
	}
	var to *dbt.Entity
	createdID := ""
	if p.ToID == "" {
		creator, ok := w.(assetCreator)
		if !ok {
			return "", errors.New("this store cannot create the proposal's new asset")
		}
		asset, err := newAsset(p.NewTo)
		if err != nil {
			return "", err
		}
		if to, err = creator.CreateAsset(ctx, asset); err != nil || to == nil {
			return "", fmt.Errorf("create %s %s: %w", p.NewTo.Type, p.NewTo.Name, err)
		}
		createdID = to.ID
	} else if to, err = w.FindEntityById(ctx, p.ToID); err != nil || to == nil {
		return "", fmt.Errorf("to asset %s not found: %w", p.ToID, err)
	}

	edge, err := w.CreateEdge(ctx, &dbt.Edge{
		Relation:   &oamgen.SimpleRelation{Name: p.Label},
		FromEntity: from,
		ToEntity:   to,
	})
	if err != nil || edge == nil {
		return "", fmt.Errorf("link %s --%s--> %s: %w", p.From, p.Label, p.To, err)
	}
	if _, err := w.CreateEdgeProperty(ctx, edge, &oamgen.SourceProperty{Source: InferenceSource,
		Confidence: p.Confidence}); err != nil {
		// without its source the relation would read as collected evidence
		return "", errors.Join(fmt.Errorf("record the source of %s --%s--> %s: %w", p.From, p.Label, p.To, err),
			undoEdge(ctx, w, edge.ID))
	}

	if err := j.RecordRelation(RelationOutcome{ProposalID: p.ID, Status: ProposalApplied, Reviewer: reviewer,
		EdgeID: edge.ID, CreatedID: createdID}); err != nil {
		return edge.ID, fmt.Errorf("%s --%s--> %s was linked but the journal was not updated: %w", p.From, p.Label,
			p.To, err)
	}

	return edge.ID, nil
}

// RetractRelation undoes an applied relation proposal: the edge it created is
// deleted and the retraction recorded.
func RetractRelation(ctx context.Context, w RelationDeleter, j *Journal, id, reviewer string) error {
	p, edgeID, err := j.AppliedRelation(id)
	if err != nil {
		return err
	}
	if edgeID != "" {
		if err := w.DeleteEdge(ctx, edgeID); err != nil {
			return fmt.Errorf("undo relation %s: %w", id, err)
		}
	}
	// the asset the apply created goes too
	if created := j.appliedOutcome(id).CreatedID; created != "" {
		if d, ok := w.(assetDeleter); ok {
			if err := d.DeleteEntity(ctx, created); err != nil {
				return fmt.Errorf("undo relation %s: remove %s: %w", id, p.To, err)
			}
		}
	}
	if err := j.RecordRelation(RelationOutcome{ProposalID: id, Status: ProposalRetracted, Reviewer: reviewer}); err != nil {
		return fmt.Errorf("%s --%s--> %s was unlinked but the journal was not updated: %w", p.From, p.Label, p.To, err)
	}

	return nil
}
