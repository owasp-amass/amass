// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// Bounds of what the address view reads.
const (
	// MaxAddressOrgs is the most organizations at one address the view
	// describes; an address with more is a shared one anyway.
	MaxAddressOrgs = 100
	// maxAddressDetail bounds each organization's identifiers and websites.
	maxAddressDetail = 10
)

// AddressView is what is known to be at a street address: where it is, the
// organizations listed at it and who listed each, their identifiers and
// websites, and whether the address is shared. It is read from what is
// stored, and decides nothing: an organization listed at an address is a
// candidate for being there, and a website a place lists is a candidate
// domain for review.
type AddressView struct {
	Address  string           `json:"address"`
	Position *AddressPosition `json:"position,omitempty"`
	// Shared marks an address more organizations are tied to than one
	// address holds (an accountant's, a registered agent's); SharedLimit is
	// that number. Their domains are not resolved.
	Shared      bool         `json:"shared,omitempty"`
	SharedLimit int          `json:"shared_limit"`
	Orgs        []AddressOrg `json:"organizations"`
	// Total is how many organizations are tied to the address; Orgs holds
	// at most MaxAddressOrgs of them.
	Total     int  `json:"total"`
	Truncated bool `json:"truncated,omitempty"`
}

// AddressPosition is where an address is on the map, and who placed it.
type AddressPosition struct {
	ID          string      `json:"id"`
	Latitude    float64     `json:"latitude"`
	Longitude   float64     `json:"longitude"`
	Uncertainty float64     `json:"uncertainty,omitempty"`
	Sources     []string    `json:"sources,omitempty"`
	Asset       graph.Asset `json:"-"`
	Edge        string      `json:"-"`
}

// AddressOrg is one organization tied to an address.
type AddressOrg struct {
	PivotOrg
	// Sources are the collectors that listed the organization at the
	// address.
	Sources     []string            `json:"sources,omitempty"`
	Identifiers []AddressIdentifier `json:"identifiers,omitempty"`
	Websites    []AddressWebsite    `json:"websites,omitempty"`
	Asset       graph.Asset         `json:"-"`
}

// AddressIdentifier is one identifier of an organization: its EIN, its
// company number, its LEI.
type AddressIdentifier struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AddressWebsite is one website an organization has. Page says what it is
// when it is not the organization's home page, such as a website a place
// listing names, which only corroborates.
type AddressWebsite struct {
	ID    string      `json:"id"`
	URL   string      `json:"url"`
	Host  string      `json:"host"`
	Page  string      `json:"page,omitempty"`
	Asset graph.Asset `json:"-"`
	Edge  string      `json:"-"`
}

// nameIdentifiers are the identifiers that only repeat an organization's
// names.
var nameIdentifiers = []string{"org_name", "legal_name"}

// AtAddress reads what is known to be at a street address. The
// organizations are the seed pivot's (ResolveSeedPivot), so the address
// view and an enumeration started from the address agree.
func AtAddress(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, addr graph.Asset,
	limits LensLimits) (AddressView, error) {
	if addr.Type != "StreetAddress" {
		return AddressView{}, errors.New("what is at an address is read from a StreetAddress, not a " + addr.Type)
	}

	res, err := ResolveSeedPivot(ctx, g, schema, addr, limits)
	if err != nil {
		return AddressView{}, err
	}
	er, _ := g.(graph.EdgeEvidenceReader)

	v := AddressView{
		Address:     res.SeedValue,
		Shared:      res.SharedAddress,
		SharedLimit: graph.HubLimit(ctx, g, "street_address", "in", PivotSharedAddressOrgs),
		Total:       len(res.Organizations),
		Orgs:        []AddressOrg{},
	}
	v.Position = addressPosition(ctx, g, er, addr.ID)

	listed, err := listedBy(ctx, g, er, addr.ID)
	if err != nil {
		return v, err
	}
	for _, po := range res.Organizations {
		if len(v.Orgs) >= MaxAddressOrgs {
			v.Truncated = true
			break
		}
		org, err := g.GetAsset(ctx, po.ID)
		if err != nil {
			continue
		}
		ao := AddressOrg{PivotOrg: po, Sources: listed[po.ID], Asset: org}
		// a shared address's organizations are listed, not described
		if !v.Shared {
			ao.Identifiers = orgIdentifiers(ctx, g, po.ID)
			ao.Websites = orgWebsites(ctx, g, er, po.ID)
		}
		v.Orgs = append(v.Orgs, ao)
	}
	return v, nil
}

// addressPosition reads where the address is, or nil.
func addressPosition(ctx context.Context, g graph.Graph, er graph.EdgeEvidenceReader, id string) *AddressPosition {
	edges, err := g.Edges(ctx, id, "out", "geolocation", time.Time{})
	if err != nil {
		return nil
	}
	for _, e := range edges {
		a, err := g.GetAsset(ctx, e.ToID)
		if err != nil || a.Type != "GeoLocation" {
			continue
		}
		return &AddressPosition{ID: a.ID, Latitude: contentFloat(a, "latitude"),
			Longitude: contentFloat(a, "longitude"), Uncertainty: contentFloat(a, "uncertainty"),
			Sources: edgeSources(ctx, er, e.ID), Asset: a, Edge: e.ID}
	}
	return nil
}

// listedBy returns, for each organization tied to the address, the
// collectors that tied it: the sources of the ContactRecord's tie to the
// address, or of the organization's own address relation.
func listedBy(ctx context.Context, g graph.Graph, er graph.EdgeEvidenceReader, id string) (map[string][]string, error) {
	out := map[string][]string{}
	add := func(org string, sources []string) {
		for _, s := range sources {
			if !slices.Contains(out[org], s) {
				out[org] = append(out[org], s)
			}
		}
	}

	for _, label := range []string{"legal_address", "hq_address", "street_address"} {
		edges, err := g.Edges(ctx, id, "in", label, time.Time{})
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			if len(out) >= MaxAddressOrgs*2 {
				return out, nil
			}
			from, err := g.GetAsset(ctx, e.FromID)
			if err != nil {
				continue
			}
			switch from.Type {
			case "Organization":
				add(from.ID, edgeSources(ctx, er, e.ID))
			case "ContactRecord":
				orgs, err := g.Edges(ctx, from.ID, "out", "organization", time.Time{})
				if err != nil {
					continue
				}
				sources := edgeSources(ctx, er, e.ID)
				for _, o := range orgs {
					add(o.ToID, sources)
				}
			}
		}
	}
	for org := range out {
		slices.Sort(out[org])
	}
	return out, nil
}

// edgeSources returns the sources recorded on a relation.
func edgeSources(ctx context.Context, er graph.EdgeEvidenceReader, id string) []string {
	if er == nil {
		return nil
	}
	ev, err := er.EdgeEvidence(ctx, id, 50)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ev {
		if e.SourceID != "" && !slices.Contains(out, e.SourceID) {
			out = append(out, e.SourceID)
		}
	}
	return out
}

// orgIdentifiers reads an organization's identifiers, other than its names.
func orgIdentifiers(ctx context.Context, g graph.Graph, id string) []AddressIdentifier {
	edges, err := g.Edges(ctx, id, "out", "id", time.Time{})
	if err != nil {
		return nil
	}
	var out []AddressIdentifier
	for _, e := range edges {
		if len(out) >= maxAddressDetail {
			break
		}
		a, err := g.GetAsset(ctx, e.ToID)
		if err != nil || a.Type != "Identifier" {
			continue
		}
		typ, val := graph.ContentString(a, "id_type"), graph.ContentString(a, "id")
		if typ == "" || val == "" || slices.Contains(nameIdentifiers, strings.ToLower(typ)) {
			continue
		}
		out = append(out, AddressIdentifier{Type: typ, ID: val})
	}
	return out
}

// orgWebsites reads an organization's websites, and what each is when it
// is not its home page.
func orgWebsites(ctx context.Context, g graph.Graph, er graph.EdgeEvidenceReader, id string) []AddressWebsite {
	edges, err := g.Edges(ctx, id, "out", "website", time.Time{})
	if err != nil {
		return nil
	}
	var out []AddressWebsite
	for _, e := range edges {
		if len(out) >= maxAddressDetail {
			break
		}
		link, ok := readWebsiteLink(ctx, g, er, e)
		if !ok || link.url.Type != "URL" {
			continue
		}
		out = append(out, AddressWebsite{ID: link.url.ID, URL: urlString(link.url),
			Host: strings.ToLower(graph.ContentString(link.url, "host")), Page: link.page, Asset: link.url,
			Edge: e.ID})
	}
	return out
}
