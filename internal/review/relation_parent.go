// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
	dbt "github.com/owasp-amass/asset-db/types"
)

// A document names a part of the organization that published it, and that
// part can belong to another part of it: an office of a library of a
// university. A proposal says which part it is (Under), and the person who
// decides can choose another: the choice is recorded with the decision, and
// is what the other documents of the same site are then proposed under.

// IsUnit reports whether the proposal puts one organization in another as
// its part, so that which part of it can be chosen.
func (p RelationProposal) IsUnit() bool { return lens.FitOfRelation(p.Label) == lens.FitPart }

// Parent is the name of the organization the relationship is recorded from.
func (p RelationProposal) Parent() string {
	if p.Under != nil {
		return p.Under.Name
	}
	return p.From
}

// ParentID is the ID of the organization the relationship is recorded
// from; empty for one that approving creates.
func (p RelationProposal) ParentID() string {
	if p.Under != nil {
		return p.Under.ID
	}
	return p.FromID
}

// unitName is what the relationship leads to, without a mark that it is new.
func (p RelationProposal) unitName() string {
	if p.NewTo != nil {
		return p.NewTo.Name
	}
	return p.To
}

// parentText says in the listings which part of the organization a unit
// belongs to.
func (p RelationProposal) parentText() string {
	if p.Under == nil {
		return ""
	}
	state := ""
	if p.Under.ID == "" {
		state = ", which is recorded with it"
	}
	return fmt.Sprintf("  part of: %s, in %s%s (approve with -under for another part)\n", p.Under.Name, p.From, state)
}

// dropUnplaced marks the pending proposals that put a unit directly in an
// organization where another says, from the same document, which part of it
// the unit belongs to.
func dropUnplaced(proposals map[string]RelationProposal, status map[string]string) {
	unit := func(p RelationProposal) string {
		return strings.Join([]string{p.Kind, p.FromID, p.Label, strings.ToLower(p.unitName())}, "\x00")
	}
	placed := map[string][]string{}
	for _, p := range proposals {
		if p.IsUnit() && p.Under != nil {
			placed[unit(p)] = append(placed[unit(p)], p.EvidenceIDs...)
		}
	}
	for id, p := range proposals {
		if status[id] != ProposalPending || !p.IsUnit() || p.Under != nil {
			continue
		}
		files := placed[unit(p)]
		if slices.ContainsFunc(p.EvidenceIDs, func(e string) bool { return slices.Contains(files, e) }) {
			status[id] = ProposalSuperseded
		}
	}
}

// latestOutcomes are the latest decision on each relation proposal.
func (j *Journal) latestOutcomes() map[string]RelationOutcome {
	out := map[string]RelationOutcome{}
	hist, _ := j.History()
	for _, raw := range hist {
		var rec struct {
			Kind string          `json:"kind"`
			Data RelationOutcome `json:"data"`
		}
		if json.Unmarshal(raw, &rec) == nil && rec.Kind == "relation_outcome" {
			out[rec.Data.ProposalID] = rec.Data
		}
	}
	return out
}

// chosenParents replaces the part a pending unit is proposed under with the
// one a person last chose for another document of the same site.
func chosenParents(proposals map[string]RelationProposal, outcomes map[string]RelationOutcome,
	status map[string]string) {
	type choice struct {
		org string
		at  time.Time
	}
	chosen := map[string]choice{}
	parents := map[string]*lens.UnitParent{}
	for id, o := range outcomes {
		p := proposals[id]
		if o.Status != ProposalApplied || o.Under == nil || o.Under.ID == "" || p.Site == "" || IsAIReviewer(o.Reviewer) {
			continue
		}
		site := p.FromID + "\x00" + p.Site
		if c, ok := chosen[site]; ok && !o.At.After(c.at) {
			continue
		}
		chosen[site] = choice{o.Under.ID, o.At}
		under := *o.Under
		under.Why = "it is the part chosen for " + p.unitName() + ", which another document at " + p.Site + " names"
		parents[site] = &under
	}
	for id, p := range proposals {
		under := parents[p.FromID+"\x00"+p.Site]
		if status[id] != ProposalPending || !p.IsUnit() || under == nil || under.ID == p.ToID ||
			p.NewTo != nil && lens.SameUnitName(p.NewTo.Name, under.Name) {
			continue
		}
		if p.Under != nil && lens.SameUnitName(p.Under.Name, under.Name) {
			// the part it was proposed under, now stored
			u := *p.Under
			u.ID, u.Key = under.ID, under.Key
			under = &u
		}
		p.Under = under
		proposals[id] = p
	}
}

// unitGraph is what placing a unit reads.
type unitGraph interface {
	graph.Graph
	graph.AssetResolver
}

// PlaceRelation returns the proposal as it is recorded with its unit under
// the part given, or directly in the organization when under is nil: a part
// or a unit stored since under its key is used, and not made again.
func PlaceRelation(ctx context.Context, g unitGraph, p RelationProposal, under *lens.UnitParent) (RelationProposal,
	error) {
	if !p.IsUnit() {
		return p, errors.New("only a part of an organization can be put under another part of it")
	}
	parent, err := g.GetAsset(ctx, p.FromID)
	if err != nil {
		return p, fmt.Errorf("organization %s: %w", p.FromID, err)
	}
	if p.Under = nil; under != nil && under.ID != p.FromID {
		u := *under
		if a, ok := storedOrganization(ctx, g, u.Key); ok && u.ID == "" {
			u.ID = a.ID
		}
		p.Under, parent = &u, u.Asset()
	}
	if p.NewTo != nil {
		to := *p.NewTo
		to.Key = lens.UnitKey(parent, to.Name)
		p.NewTo = &to
		if lens.SameUnitName(to.Name, p.Parent()) {
			return p, fmt.Errorf("%s cannot be a part of itself", to.Name)
		}
		if a, ok := storedOrganization(ctx, g, to.Key); ok {
			p.ToID, p.NewTo = a.ID, nil
		}
	}
	return p, checkBelow(ctx, g, p.ToID, parent)
}

// checkBelow refuses a parent that is the unit itself or below it.
func checkBelow(ctx context.Context, g graph.Graph, unitID string, parent graph.Asset) error {
	if unitID == "" || parent.ID == "" {
		return nil
	}
	unit, err := g.GetAsset(ctx, unitID)
	if err != nil {
		return fmt.Errorf("organization %s: %w", unitID, err)
	}
	below, err := lens.OrganizationsBelow(ctx, g, unit)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(below, func(m lens.GroupMember) bool { return m.Organization.ID == parent.ID }) {
		return fmt.Errorf("%s is %s itself, or a part of it", graph.AssetLabel(parent), graph.AssetLabel(unit))
	}
	return nil
}

func storedOrganization(ctx context.Context, g graph.AssetResolver, key string) (graph.Asset, bool) {
	if key == "" {
		return graph.Asset{}, false
	}
	res, err := g.ResolveAsset(ctx, graph.AssetSelector{Type: "Organization", Field: "unique_id", Value: key}, 2)
	if err != nil || len(res.Candidates) != 1 {
		return graph.Asset{}, false
	}
	return res.Candidates[0].Asset, true
}

// parentEntity reads the organization a proposal's relationship is recorded
// from, creating the part no source has stored, and reports whether it did.
func parentEntity(ctx context.Context, w RelationApplier, p RelationProposal) (*dbt.Entity, bool, error) {
	from, err := w.FindEntityById(ctx, p.FromID)
	if err != nil || from == nil {
		return nil, false, fmt.Errorf("from asset %s not found: %w", p.FromID, err)
	}
	if p.Under == nil {
		return from, false, nil
	}
	if p.Under.ID != "" {
		parent, err := w.FindEntityById(ctx, p.Under.ID)
		if err != nil || parent == nil {
			return nil, false, fmt.Errorf("organization %s not found: %w", p.Under.ID, err)
		}
		return parent, false, nil
	}

	parent, err := createAsset(ctx, w, &lens.NewAsset{Type: "Organization", Key: p.Under.Key, Name: p.Under.Name})
	if err != nil {
		return nil, false, err
	}
	if _, err := linkEntities(ctx, w, p, from, parent); err != nil {
		if d, ok := w.(assetDeleter); ok {
			err = errors.Join(err, d.DeleteEntity(ctx, parent.ID))
		}
		return nil, false, err
	}
	return parent, true, nil
}

// MoveRelation puts the unit an applied proposal recorded under another
// part of its organization, keeping the unit and all that is linked to it.
// placed is the proposal as PlaceRelation returns it with the new part.
func MoveRelation(ctx context.Context, g graph.Graph, w interface {
	RelationApplier
	RelationDeleter
}, j *Journal, placed RelationProposal, reviewer string) (string, error) {
	was := j.appliedOutcome(placed.ID)
	unitID := was.CreatedID
	if unitID == "" {
		unitID = placed.ToID
	}
	if unitID == "" || was.EdgeID == "" {
		return "", fmt.Errorf("proposal %s records no unit that can be moved", placed.ID)
	}
	oldParent := placed.FromID
	if was.Under != nil {
		oldParent = was.Under.ID
	}
	if placed.ParentID() == oldParent {
		return "", fmt.Errorf("%s is a part of %s already", placed.To, placed.Parent())
	}
	if err := checkBelow(ctx, g, unitID, graph.Asset{ID: placed.ParentID(), Content: map[string]any{
		"name": placed.Parent()}}); err != nil {
		return "", err
	}

	unit, err := w.FindEntityById(ctx, unitID)
	if err != nil || unit == nil {
		return "", fmt.Errorf("organization %s not found: %w", unitID, err)
	}
	parent, made, err := parentEntity(ctx, w, placed)
	if err != nil {
		return "", err
	}
	edgeID, err := linkEntities(ctx, w, placed, parent, unit)
	if err != nil {
		return "", err
	}
	if err := w.DeleteEdge(ctx, was.EdgeID); err != nil {
		return "", errors.Join(fmt.Errorf("take %s out of its organization: %w", placed.To, err), w.DeleteEdge(ctx, edgeID))
	}
	if err := j.RecordRelation(RelationOutcome{ProposalID: placed.ID, Status: ProposalApplied, Reviewer: reviewer,
		EdgeID: edgeID, CreatedID: was.CreatedID, Under: recordedParent(placed, parent.ID), MadeParent: made}); err != nil {
		return edgeID, fmt.Errorf("%s was moved but the journal was not updated: %w", placed.To, err)
	}
	return edgeID, dropEmptyParent(ctx, g, w, j, was.Under)
}

// UnitRecord is the applied proposal that recorded an organization as a
// part of another, and the ID of that other; false when none did.
func (j *Journal) UnitRecord(unitID string) (p RelationProposal, parentID string, ok bool) {
	proposals, status, err := j.relationRecords("")
	if err != nil {
		return p, "", false
	}
	outcomes := j.latestOutcomes()
	for id, p := range proposals {
		if status[id] == ProposalApplied && p.IsUnit() && unitID != "" &&
			(p.ToID == unitID || outcomes[id].CreatedID == unitID) {
			return p, p.ParentID(), true
		}
	}
	return p, "", false
}

// recordedParent is the part a decision keeps, with its ID.
func recordedParent(p RelationProposal, id string) *lens.UnitParent {
	if p.Under == nil {
		return nil
	}
	u := *p.Under
	u.ID = id
	return &u
}

// dropEmptyParent removes a part that approving a proposal created, once
// nothing is linked to it but the organization it is in.
func dropEmptyParent(ctx context.Context, g graph.Graph, w any, j *Journal, under *lens.UnitParent) error {
	d, ok := w.(assetDeleter)
	if under == nil || under.ID == "" || g == nil || !ok || !j.madeParent(under.ID) {
		return nil
	}
	out, err := g.Edges(ctx, under.ID, "out", "", time.Time{})
	if err != nil {
		return err
	}
	in, err := g.Edges(ctx, under.ID, "in", "", time.Time{})
	if err != nil || len(out) > 0 || len(in) > 1 {
		return err
	}
	if err := d.DeleteEntity(ctx, under.ID); err != nil {
		return fmt.Errorf("remove %s, which nothing is a part of any more: %w", under.Name, err)
	}
	return nil
}

// madeParent reports whether approving a proposal created the organization.
func (j *Journal) madeParent(id string) bool {
	hist, _ := j.History()
	return slices.ContainsFunc(hist, func(raw json.RawMessage) bool {
		var rec struct {
			Kind string          `json:"kind"`
			Data RelationOutcome `json:"data"`
		}
		return json.Unmarshal(raw, &rec) == nil && rec.Kind == "relation_outcome" && rec.Data.MadeParent &&
			rec.Data.Under != nil && rec.Data.Under.ID == id
	})
}

// partsOf are the names of the organizations recorded as parts of one.
func partsOf(ctx context.Context, g graph.Graph, id string) ([]string, error) {
	edges, err := g.Edges(ctx, id, "out", "org_unit", time.Time{})
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, e := range edges {
		a, err := g.GetAsset(ctx, e.ToID)
		if err != nil {
			return nil, err
		}
		names[graph.AssetLabel(a)] = true
	}
	return slices.Sorted(maps.Keys(names)), nil
}
