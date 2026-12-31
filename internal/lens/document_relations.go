// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// DocumentRelationKind is the correlator kind of the relationships documents
// state: the prefix of their proposal IDs (doc_relation-<hash>).
const DocumentRelationKind = "doc_relation"

// docRelationMaxCited bounds the documents cited on one proposal.
const docRelationMaxCited = 5

// documentFreshness is the share of its weight a finding keeps at now when
// its newest document is dated dated.
func documentFreshness(w DocumentWeights, dated, now time.Time) float64 {
	current := time.Duration(w.CurrentYears * float64(365*24*time.Hour))
	age := now.Sub(dated)
	if dated.IsZero() || w.CurrentYears <= 0 || age <= current {
		return 1
	}
	if age >= DocumentStaleAge {
		return w.AgedFactor
	}
	return 1 - (1-w.AgedFactor)*float64(age-current)/float64(DocumentStaleAge-current)
}

// newer returns the later of two times.
func newer(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// docStatement is a stored finding, as the doc_statement property holds it
// (review.StoredStatement; the lens package cannot import review).
type docStatement struct {
	Kind        string `json:"kind"`
	Subject     string `json:"subject"`
	SubjectType string `json:"subject_type"`
	Predicate   string `json:"predicate"`
	Object      string `json:"object"`
	ObjectType  string `json:"object_type"`
	SHA256      string `json:"sha256"`
}

// docRelationGraph is what the document relation correlator reads: the
// graph, and exact lookups of organizations and other assets.
type docRelationGraph interface {
	graph.Graph
	graph.OrganizationResolver
	graph.AssetResolver
}

// FindDocumentRelations proposes the relationships the documents a domain or
// organization publishes state between stored assets: a unit and its parent,
// a subsidiary and its parent, a funder, a person's role, an address. A
// finding counts only when each name resolves to exactly one stored asset by
// exact name; the documents are the subject's own, so each finding gets the
// first-party bonus, and one stated by two or more distinct document versions
// the corroboration bonus. Every candidate is a review-gated proposal: nothing
// is written until a reviewer accepts it. It reads only.
func FindDocumentRelations(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (RelationReport, error) {
	report := RelationReport{Kind: DocumentRelationKind, Candidates: []RelationCandidate{}}
	if _, err := loadDocumentSignals(); err != nil {
		return report, err
	}
	dg, ok := g.(docRelationGraph)
	if !ok {
		return report, errors.New("document relations need exact organization and asset lookups")
	}

	sources, publisher, err := documentSourcesOf(ctx, g, schema, root, limits)
	if err != nil {
		return report, err
	}

	sites, err := newSiteUnits(ctx, dg, publisher)
	if err != nil {
		return report, err
	}
	r := &docRelations{ctx: ctx, g: dg, publisher: publisher, sites: sites, resolved: map[string]docEnd{},
		found: map[string]*docRelation{}, linked: map[string]bool{}, ancestors: map[string]map[string]bool{}}
	for _, src := range sources {
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		ev, err := g.Evidence(ctx, src.FileID, allEvidence)
		if err != nil {
			return report, err
		}
		values := propertyValues(ev, propDocStatement)
		for _, v := range values {
			var st docStatement
			if json.Unmarshal([]byte(v), &st) != nil || st.Kind != "relation" || staleFinding(src.Stale, st.Predicate) {
				continue
			}
			if err := r.add(src, st); err != nil {
				return report, err
			}
		}
	}

	r.dropReversed()
	for _, d := range r.found {
		report.Candidates = append(report.Candidates, d.candidate())
	}
	sort.Slice(report.Candidates, func(i, j int) bool {
		a, b := report.Candidates[i], report.Candidates[j]
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		return a.From+a.Label+a.To < b.From+b.Label+b.To
	})
	return report, nil
}

// docEnd is a name in a finding resolved to one stored asset, or not.
type docEnd struct {
	asset graph.Asset
	ok    bool
}

// docRelation is one proposed relationship and the documents stating it. A
// destination with no ID is a unit to create on approval.
type docRelation struct {
	signal   DocumentSignal
	from, to graph.Asset
	// under is the part of from that to belongs to, and site the host the
	// first document stating it is on, for a unit of the publisher
	under    *UnitParent
	site     string
	versions map[string]bool
	files    map[string]bool
	cited    []string
	// dated is the newest date of the documents stating it
	dated time.Time
}

func (d *docRelation) candidate() RelationCandidate {
	weight := DocumentWeight(true, len(d.versions), d.dated)
	files := make([]string, 0, len(d.files))
	for id := range d.files {
		files = append(files, id)
	}
	sort.Strings(files)
	c := RelationCandidate{
		FromID:      d.from.ID,
		From:        graph.AssetLabel(d.from),
		Label:       d.signal.Label,
		ToID:        d.to.ID,
		To:          graph.AssetLabel(d.to),
		Confidence:  documentConfidence(weight),
		Signals:     d.cited,
		EvidenceIDs: files,
		Under:       d.under,
		Site:        d.site,
	}
	if d.under != nil {
		c.Signals = append(slices.Clone(c.Signals), d.under.Why)
	}
	if d.to.ID == "" {
		name := graph.ContentString(d.to, "name")
		c.To = name + " (new unit)"
		c.NewTo = &NewAsset{Type: d.to.Type, Key: d.to.Key, Name: name}
	}
	return c
}

// documentConfidence is the confidence written on an accepted edge: twice the
// signal's weight, so a first-party finding confirmed by a reviewer is 40 and
// a corroborated one 50 — below the 70 of an org-unit backed by a strong
// shared link.
func documentConfidence(weight float64) int {
	return int(math.Round(weight * 200))
}

type docRelations struct {
	ctx context.Context
	g   docRelationGraph
	// publisher is the organization that published the documents read, for
	// findings that name it as DocumentPublisher
	publisher graph.Asset
	// sites finds the part of the publisher a document's site is of
	sites    *siteUnits
	resolved map[string]docEnd
	found    map[string]*docRelation
	linked   map[string]bool
	// ancestors caches, by organization ID, the organizations stored above
	// it (ancestorsOf)
	ancestors map[string]map[string]bool
}

// add counts one finding of one document toward the relationship it states.
func (r *docRelations) add(src DocumentSource, st docStatement) error {
	sig, ok := documentSignalFor(st.Predicate, st.SubjectType, st.ObjectType)
	if !ok {
		return nil
	}
	if st.Subject == DocumentPublisher {
		return nil
	}
	var place unitPlace
	if sig.Label == "org_unit" && sig.Direction == "inverse" {
		under, site, err := r.sites.of(src.URL)
		if err != nil {
			return err
		}
		if place = (unitPlace{under: under, site: site}); place.named(st.Object) {
			return r.addUnitOfPublisher(src, st, sig, place)
		}
	}
	obj, err := r.resolve(st.ObjectType, st.Object)
	if err != nil || !obj.ok {
		return err
	}
	subj, err := r.resolve(st.SubjectType, st.Subject)
	if err != nil {
		return err
	}
	if sig.Label == "org_unit" && sig.Direction == "inverse" && r.publisher.ID != "" &&
		obj.asset.ID == r.publisher.ID {
		return r.addUnitOfPublisher(src, st, sig, place)
	}
	if !subj.ok {
		return nil
	}

	from, to := subj.asset, obj.asset
	if sig.Direction == "inverse" {
		from, to = to, from
	}
	if from.ID == to.ID {
		return nil
	}
	linked, err := r.isLinked(from.ID, to.ID, sig.Label)
	if err != nil || linked {
		return err
	}
	if bad, err := r.contradictsStored(from, to, sig.Label); err != nil || bad {
		return err
	}

	r.count(src, st, sig, from.ID+"\x00"+sig.Label+"\x00"+to.ID, from, to, unitPlace{})
	return nil
}

// count adds one document's finding to the relationship found under key.
func (r *docRelations) count(src DocumentSource, st docStatement, sig DocumentSignal, key string,
	from, to graph.Asset, place unitPlace) {
	d, ok := r.found[key]
	if !ok {
		d = &docRelation{signal: sig, from: from, to: to, under: place.under, site: place.site,
			versions: map[string]bool{}, files: map[string]bool{}}
		r.found[key] = d
	}
	version := st.SHA256
	if version == "" {
		version = src.SHA256
	}
	if version == "" {
		version = src.FileID
	}
	d.versions[version] = true
	d.dated = newer(d.dated, src.Dated)
	if !d.files[src.FileID] {
		d.files[src.FileID] = true
		if len(d.cited) < docRelationMaxCited {
			object := st.Object
			if object == DocumentPublisher {
				object = "its publisher, " + graph.AssetLabel(from)
			}
			d.cited = append(d.cited, fmt.Sprintf("%s: %q %s %q, in %s", sig.Title, st.Subject, st.Predicate,
				object, src.URL))
		}
	}
}

// resolve finds the one stored asset a name in a finding names, by exact
// name: an organization by name or legal name, a person by full name, an
// address by its text. A name that matches none, or more than one, resolves
// to nothing, so evidence never attaches to the wrong asset.
func (r *docRelations) resolve(assetType, name string) (docEnd, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return docEnd{}, nil
	}
	if name == DocumentPublisher {
		return docEnd{asset: r.publisher, ok: assetType == "Organization" && r.publisher.ID != ""}, nil
	}
	key := assetType + "\x00" + strings.ToLower(name)
	if end, ok := r.resolved[key]; ok {
		return end, nil
	}

	var end docEnd
	switch assetType {
	case "Organization":
		for _, q := range []graph.OrganizationQuery{{Name: name}, {LegalName: name}} {
			res, err := r.g.ResolveOrganizations(r.ctx, q, 2)
			if err != nil {
				return end, err
			}
			if res.Status == "matched" && len(res.Candidates) == 1 {
				end = docEnd{asset: res.Candidates[0].Asset, ok: true}
				break
			}
			if res.Status == "ambiguous" || res.Status == "truncated" {
				break
			}
		}
	case "Person", "StreetAddress":
		field := "full_name"
		if assetType == "StreetAddress" {
			field = "address"
		}
		res, err := r.g.ResolveAsset(r.ctx, graph.AssetSelector{Type: assetType, Field: field, Value: name}, 2)
		// a type the repository cannot search by that field resolves to
		// nothing
		if err == nil && res.Status == "matched" && len(res.Candidates) == 1 {
			end = docEnd{asset: res.Candidates[0].Asset, ok: true}
		}
	}
	r.resolved[key] = end
	return end, nil
}

// isLinked reports whether the two assets are already linked by the label,
// or, for organizations, by org_unit or subsidiary in either direction, so a
// known link is not proposed again.
func (r *docRelations) isLinked(fromID, toID, label string) (bool, error) {
	labels := []string{label}
	if label == "org_unit" || label == "subsidiary" {
		labels = []string{"org_unit", "subsidiary"}
	}
	for _, l := range labels {
		key := fromID + "\x00" + l + "\x00" + toID
		if v, ok := r.linked[key]; ok {
			if v {
				return true, nil
			}
			continue
		}
		edges, err := r.g.Edges(r.ctx, fromID, "both", l, time.Time{})
		if err != nil {
			return false, err
		}
		found := false
		for _, e := range edges {
			if (e.FromID == fromID && e.ToID == toID) || (e.FromID == toID && e.ToID == fromID) {
				found = true
			}
		}
		r.linked[key] = found
		if found {
			return true, nil
		}
	}
	return false, nil
}
