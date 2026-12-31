// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	oam "github.com/owasp-amass/open-asset-model"
)

// LensOrgGroup asks for the corporate group of an organization: its ultimate
// parent and every organization below it. The links are the stored
// relationships the Open Asset Model marks as one organization controlling
// another for corporate reasons (subsidiary, org_unit), so a new corporate
// relationship takes part once it is annotated. The answer is built in Go
// and never reaches the model; nothing is written.
const LensOrgGroup = "org_group"

// groupMaxDepth bounds the climb to the ultimate parent: a corporate chain
// longer than this is a loop in the stored data.
const groupMaxDepth = 32

// GroupMember is one organization of a corporate group and the stored
// relationship from its parent.
type GroupMember struct {
	Organization   graph.Asset `json:"organization"`
	ParentID       string      `json:"parent_id,omitempty"`
	Label          string      `json:"label,omitempty"`
	Depth          int         `json:"depth"`
	Jurisdiction   string      `json:"jurisdiction,omitempty"`
	RegistrationID string      `json:"registration_id,omitempty"`
}

// GroupReport is the result of the corporate group lens.
type GroupReport struct {
	// Subject is the organization the group was asked for; Domain is set
	// when it was found as an enumerated domain's main organization.
	Subject graph.Asset `json:"subject"`
	Domain  string      `json:"domain,omitempty"`
	// Tops are the organizations with no stored parent above the subject:
	// one for a consistent group, more when sources disagree.
	Tops    []graph.Asset `json:"tops"`
	Members []GroupMember `json:"members"`
	Labels  []string      `json:"labels"`
	// DocumentUnits are the units the subject's own documents name, set by
	// the caller (DocumentUnits).
	DocumentUnits []DocumentUnit `json:"document_units,omitempty"`
	Reads         int            `json:"reads"`
	// Truncated reports that the group has more than was read.
	Truncated bool   `json:"truncated"`
	Reason    string `json:"reason,omitempty"`
	// witness are the stored edges from each member's parent to it.
	witness []graph.WitnessEdge
}

// Witnesses are the stored edges from each member's parent to it, so an
// answer built from the group can cite them. It implements Witnessed.
func (r GroupReport) Witnesses() []graph.WitnessEdge { return r.witness }

// SubjectNames are the organization the group was asked for and the domain
// it was found from, which an answer may name without citing an edge.
func (r GroupReport) SubjectNames() []string {
	out := []string{graph.AssetLabel(r.Subject)}
	if r.Domain != "" {
		out = append(out, r.Domain)
	}
	return out
}

// corporateLabels returns the relationship labels from one organization to
// another that the model marks as control for corporate reasons.
func corporateLabels() []string {
	var out []string
	for _, m := range oam.RelationshipMeanings() {
		if m.Source == oam.Organization && m.Destination == oam.Organization && m.Attribution == oam.Controls &&
			m.Purpose == oam.PurposeCorporate {
			graph.AddUnique(&out, m.Label)
		}
	}

	sort.Strings(out)
	return out
}

type groupSearch struct {
	ctx    context.Context
	graph  graph.Graph
	labels []string
	report GroupReport
	assets map[string]graph.Asset
	batch  batchAssets
	// cycle names the first stored parent found to be below its child.
	cycle string
}

// spend counts one database read; the search has no read budget.
func (s *groupSearch) spend() bool {
	s.report.Reads++
	return true
}

func (s *groupSearch) truncate(reason string) {
	truncateOnce(&s.report.Truncated, &s.report.Reason, reason)
}

func (s *groupSearch) asset(id string) (graph.Asset, error) {
	if a, ok := s.assets[id]; ok {
		return a, nil
	}
	if a, ok := s.batch.get(id); ok {
		s.assets[id] = a
		return a, nil
	}
	s.spend()
	a, err := s.graph.GetAsset(s.ctx, id)
	if err == nil {
		s.assets[id] = a
	}

	return a, err
}

// links returns the corporate relationships of an organization in one
// direction, with the organization at the other end.
func (s *groupSearch) links(id, dir string) ([]graph.Relation, error) {
	var out []graph.Relation
	byLabel, partial, err := graph.ReadLabels(s.ctx, s.graph, id, dir, s.labels, 0, s.spend)
	if err != nil {
		return nil, err
	}
	for _, label := range s.labels {
		edges, more := byLabel[label], partial[label]
		if more {
			s.truncate(fmt.Sprintf("more %s %s relationships on organization %s than one read returns", dir,
				label, id))
		}
		if err := s.batch.load(s.ctx, s.graph, edges, dir, s.spend); err != nil {
			return nil, err
		}
		for _, e := range edges {
			other := e.ToID
			if dir == "in" {
				other = e.FromID
			}
			if other == id {
				continue
			}

			a, err := s.asset(other)
			if err != nil {
				return nil, err
			}
			if a.Type == "Organization" {
				out = append(out, e)
			}
		}
	}

	return out, nil
}

// FindCorporateGroup climbs from an organization to the organizations with
// no stored parent above it, then lists every organization below them,
// following the corporate relationships the model defines. root
// is an Organization, or an enumerated domain's FQDN, whose main
// organization the family lens decides. It reads only.
func FindCorporateGroup(ctx context.Context, g graph.Graph, root graph.Asset) (GroupReport, error) {
	s := &groupSearch{ctx: ctx, graph: g, labels: corporateLabels(), assets: map[string]graph.Asset{}}
	s.report.Labels = s.labels
	if len(s.labels) == 0 {
		return s.report, errors.New("the model defines no corporate relationships")
	}

	subject := root
	if root.Type == "FQDN" {
		family, err := FindOrganizationFamily(ctx, g, root)
		if err != nil {
			return s.report, fmt.Errorf("main organization of %s: %w", graph.FQDNName(root), err)
		}
		if family.Main == nil {
			return s.report, fmt.Errorf("no organization is tied to %s", graph.FQDNName(root))
		}

		s.report.Domain = family.Domain
		subject = *family.Main
	}
	if subject.Type != "Organization" {
		return s.report, errors.New("the org-group lens starts from an organization or an enumerated domain")
	}

	s.report.Subject = subject
	s.assets[subject.ID] = subject
	tops, err := s.climb(subject)
	if err != nil {
		return s.report, err
	}

	if len(tops) == 0 {
		// Every organization above the subject has a parent: the stored
		// relationships form a cycle.
		tops = []graph.Asset{subject}
		reason := "the stored corporate relationships form a cycle"
		if s.cycle != "" {
			reason += ": " + s.cycle
		}

		s.truncate(reason)
	}

	s.report.Tops = tops
	if err := s.descend(tops); err != nil {
		return s.report, err
	}

	return s.report, nil
}

// OrganizationsBelow lists an organization, first and at depth zero, and
// every organization stored below it, breadth first.
func OrganizationsBelow(ctx context.Context, g graph.Graph, top graph.Asset) ([]GroupMember, error) {
	s := &groupSearch{ctx: ctx, graph: g, labels: corporateLabels(), assets: map[string]graph.Asset{top.ID: top}}
	err := s.descend([]graph.Asset{top})
	return s.report.Members, err
}

// climb returns the organizations above subject that have no stored
// parent: the ultimate parent, or several when sources disagree.
func (s *groupSearch) climb(subject graph.Asset) ([]graph.Asset, error) {
	var tops []graph.Asset
	seen := map[string]bool{subject.ID: true}
	level := []string{subject.ID}
	for depth := 0; len(level) > 0; depth++ {
		if depth >= groupMaxDepth {
			s.truncate(fmt.Sprintf("more than %d levels of parents", groupMaxDepth))
			for _, id := range level {
				tops = append(tops, s.assets[id])
			}

			break
		}

		var next []string
		for _, id := range level {
			parents, err := s.links(id, "in")
			if err != nil {
				return tops, err
			}
			if len(parents) == 0 {
				tops = append(tops, s.assets[id])
				continue
			}
			for _, e := range parents {
				if !seen[e.FromID] {
					seen[e.FromID] = true
					next = append(next, e.FromID)
				} else if s.cycle == "" {
					s.cycle = fmt.Sprintf("%s is stored as a %s of %s, which is below it",
						graph.AssetLabel(s.assets[id]), e.Label, graph.AssetLabel(s.assets[e.FromID]))
				}
			}
		}

		level = next
	}

	sort.Slice(tops, func(i, j int) bool { return tops[i].ID < tops[j].ID })
	return tops, nil
}

// descend lists the tops and every organization below them, breadth first.
func (s *groupSearch) descend(tops []graph.Asset) error {
	seen := map[string]bool{}
	type queued struct {
		id    string
		depth int
	}

	var queue []queued
	for _, t := range tops {
		seen[t.ID] = true
		s.report.Members = append(s.report.Members, s.member(t, "", "", 0))
		queue = append(queue, queued{id: t.ID})
	}
	for len(queue) > 0 {
		if err := s.ctx.Err(); err != nil {
			return err
		}

		cur := queue[0]
		queue = queue[1:]
		children, err := s.links(cur.id, "out")
		if err != nil {
			return err
		}

		sort.Slice(children, func(i, j int) bool { return children[i].ToID < children[j].ToID })
		for _, e := range children {
			if seen[e.ToID] {
				continue
			}
			seen[e.ToID] = true
			s.report.Members = append(s.report.Members, s.member(s.assets[e.ToID], cur.id, e.Label, cur.depth+1))
			s.report.witness = append(s.report.witness, WitnessOf(e, s.assets[cur.id], s.assets[e.ToID]))
			queue = append(queue, queued{id: e.ToID, depth: cur.depth + 1})
		}
	}

	return nil
}

func (s *groupSearch) member(o graph.Asset, parent, label string, depth int) GroupMember {
	return GroupMember{Organization: o, ParentID: parent, Label: label, Depth: depth,
		Jurisdiction: graph.ContentString(o, "jurisdiction"), RegistrationID: graph.ContentString(o, "registration_id")}
}

// FormatGroupReport renders a corporate group as an indented tree.
func FormatGroupReport(r GroupReport) string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Subject)
	if r.Domain != "" {
		fmt.Fprintf(&b, "Corporate group of %s, the main organization of %s", subject, r.Domain)
	} else {
		fmt.Fprintf(&b, "Corporate group of %s", subject)
	}

	fmt.Fprintf(&b, " (%d organization(s), %d reads), from stored %s relationships.\n", len(r.Members), r.Reads,
		strings.Join(r.Labels, " and "))

	if len(r.Members) <= 1 {
		fmt.Fprintf(&b, "No parent, subsidiary or unit of %s is stored. GLEIF records parents and subsidiaries "+
			"for organizations with an LEI, and reviewed department proposals add units.\n", subject)
		formatDocumentUnits(&b, r.DocumentUnits)
		return b.String()
	}
	if len(r.Tops) > 1 {
		names := make([]string, 0, len(r.Tops))
		for _, t := range r.Tops {
			names = append(names, graph.AssetLabel(t))
		}

		fmt.Fprintf(&b, "Sources disagree on the ultimate parent: %s.\n", strings.Join(names, "; "))
	} else if len(r.Tops) == 1 && r.Tops[0].ID != r.Subject.ID {
		fmt.Fprintf(&b, "Ultimate parent: %s.\n", graph.AssetLabel(r.Tops[0]))
	}

	children := map[string][]GroupMember{}
	var roots []GroupMember
	for _, m := range r.Members {
		if m.ParentID == "" {
			roots = append(roots, m)
		} else {
			children[m.ParentID] = append(children[m.ParentID], m)
		}
	}

	var write func(m GroupMember)
	write = func(m GroupMember) {
		b.WriteString(strings.Repeat("  ", m.Depth))
		if m.Label != "" {
			b.WriteString(m.Label + ": ")
		}

		b.WriteString(graph.AssetLabel(m.Organization))
		var reg []string
		for _, v := range []string{m.Jurisdiction, m.RegistrationID} {
			if v != "" {
				reg = append(reg, v)
			}
		}
		if len(reg) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(reg, " "))
		}
		if m.Organization.ID == r.Subject.ID {
			b.WriteString(" <- asked about")
		}

		b.WriteString("\n")
		for _, c := range children[m.Organization.ID] {
			write(c)
		}
	}
	for _, m := range roots {
		write(m)
	}

	b.WriteString("These are stored relationships, not verified ownership.")
	if r.Truncated {
		b.WriteString(" Results are partial (" + r.Reason + ").")
	}

	b.WriteString("\n")
	formatDocumentUnits(&b, r.DocumentUnits)
	return b.String()
}
