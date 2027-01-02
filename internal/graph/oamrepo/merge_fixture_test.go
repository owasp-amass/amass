// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

func (f mergeFixture) org(id string) *oamorg.Organization {
	f.t.Helper()
	ent, err := f.repo.FindEntityById(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return ent.Asset.(*oamorg.Organization)
}

// nameClaims returns the organization names the entity claims.
func (f mergeFixture) nameClaims(ent *dbt.Entity) []string {
	f.t.Helper()
	edges, err := f.repo.OutgoingEdges(f.ctx, ent, time.Time{}, "id")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range edges {
		to, err := f.repo.FindEntityById(f.ctx, e.ToEntity.ID)
		if err != nil {
			f.t.Fatal(err)
		}
		if id, ok := to.Asset.(*oamgen.Identifier); ok && id.Type == oamgen.OrganizationName {
			out = append(out, id.ID)
		}
	}
	return out
}

// aliases returns the other names the person is known by.
func (f mergeFixture) aliases(ent *dbt.Entity) []string {
	return f.tagValues(ent, graph.PersonAlias)
}

// tagValues returns the values of the entity's properties named name.
func (f mergeFixture) tagValues(ent *dbt.Entity, name string) []string {
	f.t.Helper()
	tags, err := f.repo.FindEntityTags(f.ctx, ent, time.Time{}, name)
	if err != nil {
		return nil
	}
	var out []string
	for _, t := range tags {
		if t.Property.Name() == name {
			out = append(out, t.Property.Value())
		}
	}
	return out
}

type mergeFixture struct {
	t    *testing.T
	ctx  context.Context
	repo repository.Repository
}

func (f mergeFixture) asset(a oam.Asset) *dbt.Entity {
	f.t.Helper()
	e, err := f.repo.CreateAsset(f.ctx, a)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

func (f mergeFixture) edge(from, to *dbt.Entity, label, src string) *dbt.Edge {
	f.t.Helper()
	e, err := f.repo.CreateEdge(f.ctx, &dbt.Edge{FromEntity: from, ToEntity: to,
		Relation: &oamgen.SimpleRelation{Name: label}})
	if err != nil {
		f.t.Fatal(err)
	}
	if src != "" {
		if _, err := f.repo.CreateEdgeProperty(f.ctx, e, &oamgen.SourceProperty{DataSource: src, Confidence: 100}); err != nil {
			f.t.Fatal(err)
		}
	}
	return e
}

// links returns "direction label other-id" for each of id's edges.
func (f mergeFixture) links(id string) map[string]*dbt.Edge {
	f.t.Helper()
	ent, err := f.repo.FindEntityById(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}

	out := map[string]*dbt.Edge{}
	for _, dir := range []string{"out", "in"} {
		var edges []*dbt.Edge
		if dir == "out" {
			edges, err = f.repo.OutgoingEdges(f.ctx, ent, time.Time{})
		} else {
			edges, err = f.repo.IncomingEdges(f.ctx, ent, time.Time{})
		}
		if err != nil && !emptyEdgeLookup(err) {
			f.t.Fatal(err)
		}
		for _, e := range edges {
			other := e.ToEntity.ID
			if dir == "in" {
				other = e.FromEntity.ID
			}
			out[dir+" "+e.Relation.Label()+" "+other] = e
		}
	}
	return out
}

func (f mergeFixture) edgeSources(e *dbt.Edge) []string {
	f.t.Helper()
	tags, err := f.repo.FindEdgeTags(f.ctx, e, time.Time{})
	if err != nil && !emptyTagLookup(err) {
		f.t.Fatal(err)
	}
	var out []string
	for _, t := range tags {
		out = append(out, source(t.Property))
	}
	return out
}

func (f mergeFixture) entitySources(id string) []string {
	f.t.Helper()
	ent, err := f.repo.FindEntityById(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	tags, err := f.repo.FindEntityTags(f.ctx, ent, time.Time{})
	if err != nil && !emptyTagLookup(err) {
		f.t.Fatal(err)
	}
	var out []string
	for _, t := range tags {
		out = append(out, source(t.Property))
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
