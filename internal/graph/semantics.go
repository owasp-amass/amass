// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import oam "github.com/owasp-amass/open-asset-model"

// RelationMeaning is what the model says about one OAM transition.
type RelationMeaning struct {
	Attribution string
	Purpose     string
	// Vendor is false when a third_party destination is registry or
	// protocol infrastructure (an abuse desk, RDAP, WHOIS or OCSP endpoint)
	// rather than a party the source depends on.
	Vendor bool
}

// ModelMeaning is what the Open Asset Model says a relationship means, and
// whether it defines one.
func ModelMeaning(source, label, relationType, destination string) (RelationMeaning, bool) {
	m, ok := oam.RelationshipMeaning(oam.AssetType(source), label, oam.RelationType(relationType),
		oam.AssetType(destination))
	return RelationMeaning{Attribution: string(m.Attribution), Purpose: string(m.Purpose),
		Vendor: m.Vendor || m.Attribution != oam.ThirdParty}, ok
}

// SemanticsCatalog is implemented by schema catalogs that carry the full
// relationship semantics (see ModelMeaning).
type SemanticsCatalog interface {
	Meaning(source, label, relationType, destination string) (RelationMeaning, bool)
}

type MeaningFunc func(source, label, relationType, destination string) (RelationMeaning, bool)

// MeaningsOf returns the semantics lookup of cat: the full table when cat
// is a SemanticsCatalog, otherwise attribution only (no purpose, every
// third party treated as a vendor). It returns nil without attribution.
func MeaningsOf(cat any) MeaningFunc {
	if s, ok := cat.(SemanticsCatalog); ok {
		return s.Meaning
	}
	if a, ok := cat.(AttributionCatalog); ok {
		return func(source, label, relationType, destination string) (RelationMeaning, bool) {
			attr, ok := a.Attribution(source, label, relationType, destination)
			return RelationMeaning{Attribution: attr, Vendor: true}, ok
		}
	}

	return nil
}

// WitnessEdge is one stored relationship that supports an answer, with
// the labels of its two assets.
type WitnessEdge struct {
	EdgeID       string `json:"edge_id"`
	Label        string `json:"label"`
	RelationType string `json:"relation_type"`
	FromID       string `json:"from_id"`
	FromType     string `json:"from_type"`
	From         string `json:"from"`
	ToID         string `json:"to_id"`
	ToType       string `json:"to_type"`
	To           string `json:"to"`
	// Detail summarizes the stored relation's own fields, such as
	// "443/tcp" for a port relation.
	Detail string `json:"detail,omitempty"`
}

// ComputedRelation is the RelationType of a WitnessEdge no database holds:
// what a lens worked out from stored data and its own catalogs, such as the
// vulnerabilities a software version matches. It is evidence to cite, always
// marked as computed, and is never written to the graph.
const ComputedRelation = "computed"

// Attribution values, the model's.
const (
	AttrController  = string(oam.Controller)
	AttrControls    = string(oam.Controls)
	AttrSameSubject = string(oam.SameSubject)
	AttrThirdParty  = string(oam.ThirdParty)
	AttrShared      = string(oam.Shared)
	// attrInfrastructure is a technical dependency such as DNS resolution.
	AttrInfrastructure = string(oam.Infrastructure)
)

// AttributionCatalog is implemented by schema catalogs that know what each
// OAM relationship says about who controls an asset (see ModelMeaning).
type AttributionCatalog interface {
	Attribution(source, label, relationType, destination string) (string, bool)
}
