// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// NewParent, before a name, asks for a part of the organization that is not
// recorded yet: it is recorded with the unit put under it.
const NewParent = "new:"

// chosenByReviewer is why a unit is under a part a person chose.
const chosenByReviewer = "chosen by the reviewer"

// maxParentChoices bounds the organizations offered as a unit's parent;
// any other is found by its name.
const maxParentChoices = 200

// ParentChoice is an organization a unit can be recorded as a part of.
type ParentChoice struct {
	// Under is what the decision carries (-under).
	Under string `json:"under"`
	Name  string `json:"name"`
	// Depth is how far below the organization it is.
	Depth int `json:"depth"`
	// Best marks the one proposed, New one that is not recorded yet, and Why
	// says what named it.
	Best bool   `json:"best,omitempty"`
	New  bool   `json:"new,omitempty"`
	Why  string `json:"why,omitempty"`
}

// ParentOptions are the organizations a proposal about one of them can be
// recorded with, besides any other that is stored.
type ParentOptions struct {
	Parents []ParentChoice `json:"parents,omitempty"`
	// More says that there are more than these.
	More bool `json:"more_parents,omitempty"`
	// As is how the one asked about is recorded to relate to the one chosen
	// (lens.Fit).
	As lens.Fit `json:"parents_as,omitempty"`
	// Unrecorded says that a part no source has stored can be named too.
	Unrecorded bool `json:"new_parent,omitempty"`
}

// ParentChoices lists, for a proposal that puts a unit in an organization or
// asks how two organizations relate, the organization proposed and the parts
// stored below it, each below its parent; none for any other proposal.
func ParentChoices(ctx context.Context, g graph.Graph, j *review.Journal, id string) (ParentOptions, error) {
	if j == nil || g == nil {
		return ParentOptions{}, nil
	}
	if isRelationProposal(id) {
		if p, err := j.PendingRelation(id); err == nil && p.IsUnit() {
			return parentsIn(ctx, g, p)
		}
	}
	q, ok, err := j.OrgQuestion(id)
	if err != nil || !ok || q.Status != review.ProposalPending {
		return ParentOptions{}, err
	}
	out, err := parentsIn(ctx, g, review.RelationProposal{FromID: q.OtherID, From: q.Other, ToID: q.SubjectID})
	out.As, out.Unrecorded = relatesAs(q), false
	return out, err
}

// relatesAs is how the subject of a question is recorded to relate to
// another organization than the one asked about, when no answer says it: as
// was proposed, and as its part where that is no relation to it.
func relatesAs(q review.OrgQuestion) lens.Fit {
	if label, fromOther := q.Proposed.Relation(); label != "" && fromOther {
		return q.Proposed
	}
	return lens.FitPart
}

// parentsIn lists the organization a proposal's relationship is recorded
// from with its parts, without what the relationship leads to.
func parentsIn(ctx context.Context, g graph.Graph, p review.RelationProposal) (ParentOptions, error) {
	top, err := g.GetAsset(ctx, p.FromID)
	if err != nil {
		return ParentOptions{}, err
	}
	members, err := lens.OrganizationsBelow(ctx, g, top)
	if err != nil {
		return ParentOptions{}, err
	}

	below := map[string][]lens.GroupMember{}
	for _, m := range members[1:] {
		below[m.ParentID] = append(below[m.ParentID], m)
	}
	for _, list := range below {
		slices.SortStableFunc(list, func(a, b lens.GroupMember) int {
			return strings.Compare(strings.ToLower(graph.AssetLabel(a.Organization)),
				strings.ToLower(graph.AssetLabel(b.Organization)))
		})
	}
	best := func(id string) (bool, string) {
		if id != p.ParentID() {
			return false, ""
		}
		if p.Under != nil {
			return true, p.Under.Why
		}
		return true, ""
	}
	isBest, why := best(top.ID)
	more := false
	choices := []ParentChoice{{Under: top.ID, Name: graph.AssetLabel(top), Best: isBest, Why: why}}
	if p.Under != nil && p.Under.ID == "" {
		choices = append(choices, ParentChoice{Under: NewParent + p.Under.Name, Name: p.Under.Name, Depth: 1, Best: true,
			New: true, Why: p.Under.Why})
	}
	var walk func(id string)
	walk = func(id string) {
		for _, m := range below[id] {
			switch {
			case m.Organization.ID == p.ToID:
				// neither the unit itself nor what is below it
				continue
			case len(choices) == maxParentChoices:
				more = true
				return
			}
			isBest, why := best(m.Organization.ID)
			choices = append(choices, ParentChoice{Under: m.Organization.ID, Name: graph.AssetLabel(m.Organization),
				Depth: m.Depth, Best: isBest, Why: why})
			walk(m.Organization.ID)
		}
	}
	walk(top.ID)
	return ParentOptions{Parents: choices, More: more, As: lens.FitPart, Unrecorded: true}, nil
}

// parentNamed is the part of the organization orgID that text asks for: an
// ID, a name, or NewParent and a name; nil for the organization itself.
// suggested is the part the proposal puts its unit under.
func parentNamed(ctx context.Context, g oamrepo.Adapter, orgID string, suggested *lens.UnitParent,
	text string) (*lens.UnitParent, error) {
	top, err := g.GetAsset(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("organization %s: %w", orgID, err)
	}
	name, isNew := strings.CutPrefix(text, NewParent)
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return nil, errors.New("-under needs an organization's name or ID")
	}
	if suggested != nil && suggested.ID == "" && lens.SameUnitName(name, suggested.Name) {
		return suggested, nil
	}
	if name == orgID && !isNew {
		return nil, nil
	}
	members, err := lens.OrganizationsBelow(ctx, g, top)
	if err != nil {
		return nil, err
	}

	var found []graph.Asset
	for _, m := range members {
		if o := m.Organization; !isNew && o.ID == name || lens.SameUnitName(graph.AssetLabel(o), name) ||
			lens.SameUnitName(graph.ContentString(o, "name"), name) {
			found = append(found, o)
		}
	}
	if len(found) == 0 && isNew {
		return &lens.UnitParent{Key: lens.UnitKey(top, name), Name: name, Why: chosenByReviewer}, nil
	}
	if len(found) == 0 {
		if o, err := g.GetAsset(ctx, name); err == nil && o.Type == "Organization" {
			found = append(found, o)
		} else if res, err := g.ResolveOrganizations(ctx, graph.OrganizationQuery{Name: name}, 5); err == nil {
			for _, c := range res.Candidates {
				found = append(found, c.Asset)
			}
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no stored organization is named %q; to record it as a part of %s, use %s%s", name,
			graph.AssetLabel(top), NewParent, name)
	case 1:
		if found[0].ID == orgID {
			return nil, nil
		}
		return lens.UnitParentOf(found[0], chosenByReviewer), nil
	}
	ids := make([]string, 0, len(found))
	for _, o := range found {
		ids = append(ids, o.ID)
	}
	return nil, fmt.Errorf("%d organizations are named %q: give the ID of one (%s)", len(found), name,
		strings.Join(ids, ", "))
}

// approveUnit approves a relation proposal that puts a unit in an
// organization, under the part of it chosen or proposed, or moves the unit
// of one applied already. done is false for any other proposal, or when the
// answer is another than that it is a part.
func approveUnit(ctx context.Context, g oamrepo.Adapter, j *review.Journal, c Choice, out *bytes.Buffer) (done bool,
	err error) {
	if j == nil || c.Reviewer == "" || c.As != "" && lens.Fit(c.As) != lens.FitPart {
		return false, nil
	}
	proposals, status, err := j.RelationState("")
	if err != nil {
		return false, err
	}
	p, ok := proposals[c.ID]
	if !ok || !p.IsUnit() || status[c.ID] != review.ProposalPending && (status[c.ID] != review.ProposalApplied ||
		c.Under == "") {
		return false, nil
	}

	under := p.Under
	if c.Under != "" {
		if under, err = parentNamed(ctx, g, p.FromID, p.Under, c.Under); err != nil {
			return true, err
		}
	}
	placed, err := review.PlaceRelation(ctx, g, p, under)
	if err != nil {
		return true, err
	}
	if status[c.ID] == review.ProposalPending {
		return true, applyRelation(ctx, g.Repo, j, placed, c.Reviewer, out)
	}
	return true, moveUnit(ctx, g, j, placed, c.Reviewer, out)
}

// moveUnit puts an applied proposal's unit where placed says, and says so.
func moveUnit(ctx context.Context, g oamrepo.Adapter, j *review.Journal, placed review.RelationProposal,
	reviewer string, out *bytes.Buffer) error {
	if _, err := review.MoveRelation(ctx, g, g.Repo, j, placed, reviewer); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Moved %s: it is a part of %s now. Undo with `amass review retract %s -reviewer %s`.\n",
		unitOf(placed), placed.Parent(), placed.ID, reviewer)
	return err
}

// moveBelow answers that one organization is a part of another where it is
// recorded as a part of one above that other: it is moved there, since a
// part of a part is a part of the whole. done is false when it is not.
func moveBelow(ctx context.Context, g oamrepo.Adapter, j *review.Journal, unitID, parentID, reviewer string,
	out *bytes.Buffer) (done bool, err error) {
	p, above, ok := j.UnitRecord(unitID)
	if !ok || above == parentID {
		return false, nil
	}
	top, err := g.GetAsset(ctx, above)
	if err != nil {
		return false, nil
	}
	below, err := lens.OrganizationsBelow(ctx, g, top)
	if err != nil {
		return false, err
	}
	for _, m := range below[1:] {
		if m.Organization.ID != parentID {
			continue
		}
		placed, err := review.PlaceRelation(ctx, g, p, lens.UnitParentOf(m.Organization, chosenByReviewer))
		if err != nil {
			return true, err
		}
		return true, moveUnit(ctx, g, j, placed, reviewer, out)
	}
	return false, nil
}

// unitQuestion asks about a unit of an organization in one line.
func unitQuestion(p review.RelationProposal) string {
	return fmt.Sprintf("Is %s a part of %s?", unitOf(p), p.Parent())
}

// unitOf is the name of the unit a proposal records.
func unitOf(p review.RelationProposal) string {
	if p.NewTo != nil {
		return p.NewTo.Name
	}
	return p.To
}

// asNewUnit makes the record of a proposal to record a new unit ask which
// organization it is a part of, together with the others from one site.
func (r record) asNewUnit(p review.RelationProposal) record {
	r.unit = p.IsUnit()
	if !p.IsUnit() || p.NewTo == nil {
		return r
	}
	r.question, r.parent, r.newName = unitQuestion(p), p.Parent(), p.NewTo.Name
	r.explain = func(x explained) Explanation { return explainNewUnit(p, x) }
	if p.Site != "" {
		r.alike, r.alikeOf = alikeKey("unit", p.FromID, p.Parent(), []string{p.Site}), "units"
		r.askAll = func(n int) string { return fmt.Sprintf("Are these %d units parts of %s?", n, p.Parent()) }
	}
	return r
}

// explainNewUnit explains a proposal to record a unit a document names.
func explainNewUnit(p review.RelationProposal, x explained) Explanation {
	unit, top := unitOf(p), x.name(p.FromID, p.From)
	if x.each != "" {
		unit = x.each
	}
	parent := top
	if p.Under != nil {
		parent = x.name(p.Under.ID, p.Under.Name)
	}
	out := Explanation{Strength: strengthOf(percent(p.Confidence)), Clues: asRecorded(p.Signals),
		describe: []string{p.ParentID()}, Reject: nothingRecorded,
		Means:   fmt.Sprintf("A document of %s names %s, which no source has recorded.", top, unit),
		Approve: eachBegins(fmt.Sprintf("%s will be recorded as a part of %s.", unit, parent)) + canUndo}
	if x.each != "" {
		out.Clues = nil
		if p.Under != nil {
			out.Clues = asRecorded([]string{p.Under.Why})
		}
		out.Means = fmt.Sprintf("Documents at %s name %s, which no source has recorded.", p.Site, unit)
	}
	if p.Under != nil {
		out.Means += fmt.Sprintf(" They are on the pages of %s, a part of %s.", parent, top)
		if p.Under.ID == "" {
			out.Approve = fmt.Sprintf("%s is not recorded yet: it will be, as a part of %s. ", parent, top) + out.Approve
		}
	}
	out.Notes = append(out.Notes, "When you approve, you can choose another organization it is a part of.")
	return out
}

// relationEntities are the stored assets a relation proposal is about, the
// one its relationship is recorded from first.
func relationEntities(p review.RelationProposal) []string {
	if id := p.ParentID(); id != "" && id != p.FromID {
		return []string{id, p.FromID, p.ToID}
	}
	return []string{p.FromID, p.ToID}
}
