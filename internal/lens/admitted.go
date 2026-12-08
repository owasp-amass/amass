// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// AdmittedDomains returns the domains admitted into the scope of the
// organizations with the given entity IDs: the scope expansions approved
// for them (review.Journal.AdmittedDomains).
type AdmittedDomains func(orgIDs []string) []string

type admittedKey struct{}

// WithAdmitted returns ctx carrying where the lenses read the domains
// admitted for an organization. A lens's footprint walk then starts from
// them too, beside the organization: an approved scope expansion is the
// organization's domain to every lens, as it is to the correlation view,
// though nothing in the database ties it to the organization.
func WithAdmitted(ctx context.Context, f AdmittedDomains) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, admittedKey{}, f)
}

// admittedRoots are the stored domains admitted for the organizations among
// roots, other than the roots themselves.
func (w *lensWalker) admittedRoots(roots []graph.Asset) []graph.Asset {
	f, _ := w.ctx.Value(admittedKey{}).(AdmittedDomains)
	if f == nil {
		return nil
	}

	var orgs []string
	have := map[string]bool{}
	for _, r := range roots {
		have[r.ID] = true
		if r.Type == "Organization" {
			orgs = append(orgs, r.ID)
		}
	}
	if len(orgs) == 0 {
		return nil
	}

	resolver, ok := w.graph.(graph.AssetResolver)
	if !ok {
		return nil
	}

	var out []graph.Asset
	for _, d := range f(orgs) {
		w.report.Reads++
		res, err := resolver.ResolveAsset(w.ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: d}, 2)
		if err != nil || len(res.Candidates) == 0 {
			continue
		}
		if a := res.Candidates[0].Asset; !have[a.ID] {
			have[a.ID] = true
			out = append(out, a)
		}
	}
	return out
}

// UnvettedDomains returns the domains the scope expansion admitted for the
// organizations with the given entity IDs by itself, by the admission rule
// or a model, with no person's approval (review.Journal.UnvettedDomains).
type UnvettedDomains func(orgIDs []string) []string

type unvettedKey struct{}

// WithUnvetted returns ctx carrying where the related-domains search reads
// the domains admitted without a person. They stay the organization's own,
// but what is found only through them is the expansion vouching for its own
// choices: a strong signal that rests on nothing else counts as supporting
// (HorizontalDomain.UnvettedSignals), so one admission that went wrong, such
// as a vendor-hosted site whose vendor tags it carries, cannot by itself
// admit more.
func WithUnvetted(ctx context.Context, f UnvettedDomains) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, unvettedKey{}, f)
}

// unvettedFor returns the unvetted domains of the organization, or none.
func unvettedFor(ctx context.Context, orgID string) []string {
	f, _ := ctx.Value(unvettedKey{}).(UnvettedDomains)
	if f == nil {
		return nil
	}
	return f([]string{orgID})
}
