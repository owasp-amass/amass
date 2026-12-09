// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// identityPivot ties other registered domains to the organization through
// its identity system (engine/plugins/identity):
//   - another domain whose identity tenant is the same Identifier (an Entra
//     tenant GUID or an Okta organization, FQDN --account_id--> Identifier of
//     one of semantics.IdentityTenantTypes, or the identity_tenant relation it
//     was stored under before) as one of the organization's domains
//     (SigSharedIdentityTenant);
//   - a domain signing in at a federation server whose token-signing
//     certificate is also one of the organization's own federation servers'
//     (SigSharedSigningCert).
func identityPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string, skips *hubSkips,
	add func(string, string, string, ...graph.WitnessEdge)) {
	hubs := map[string]hubCheck{}
	tenantHub := func(idType string) hubCheck {
		h, ok := hubs[idType]
		if !ok {
			h = signalHub(ctx, g, relatedHub(SigSharedIdentityTenant), graph.HubSource{Label: graph.AccountIDLabel,
				Direction: "in", AssetType: "Identifier", Property: "id_type", Value: idType}, "identity tenant", skips)
			hubs[idType] = h
		}
		return h
	}
	certHub := signalHub(ctx, g, relatedHub(SigSharedSigningCert), graph.HubSource{}, "signing certificate", skips)

	seen := map[string]bool{}
	for _, apexID := range ownApexes {
		for _, te := range tenantEdges(ctx, g, apexID, "out") {
			if seen[te.ToID] {
				continue
			}
			seen[te.ToID] = true
			if ident, err := g.GetAsset(ctx, te.ToID); err == nil {
				sharedTenant(ctx, g, te, ownDomains, tenantHub(graph.ContentString(ident, "id_type")), add)
			}
		}

		idps, _ := g.Edges(ctx, apexID, "out", "identity_provider", time.Time{})
		for _, ie := range idps {
			if withinAny(hostOf(ctx, g, ie.ToID), ownDomains) {
				sharedSigningCerts(ctx, g, ie, ownDomains, certHub, add)
			}
		}
	}
}

// sharedTenant adds the other registered domains whose identity tenant is
// the one te reaches, unless more domains than the hub limit share it (a
// provider's or managed service's tenant).
func sharedTenant(ctx context.Context, g graph.Graph, te graph.Relation, ownDomains []string, hub hubCheck,
	add func(string, string, string, ...graph.WitnessEdge)) {
	holders := tenantEdges(ctx, g, te.ToID, "in")
	apexes := map[string]graph.Relation{}
	for _, he := range holders {
		if apex := apexOf(ctx, g, he.FromID); apex != "" {
			apexes[apex] = he
		}
	}
	tenant := assetName(ctx, g, te.ToID)
	if hub.over(tenant, len(apexes), false) {
		return
	}
	ownW := witnessOf(te, "FQDN", "Identifier")
	for _, apex := range sortedRelationKeys(apexes) {
		if !withinAny(apex, ownDomains) {
			add(apex, SigSharedIdentityTenant, "same identity tenant "+tenant, ownW,
				witnessOf(apexes[apex], "FQDN", "Identifier"))
		}
	}
}

// sharedSigningCerts adds the registered domains of the other federation
// servers that sign with one of the certificates of the organization's own
// federation server ie reaches, and of the domains signing in at them.
func sharedSigningCerts(ctx context.Context, g graph.Graph, ie graph.Relation, ownDomains []string, hub hubCheck,
	add func(string, string, string, ...graph.WitnessEdge)) {
	certs, _ := g.Edges(ctx, ie.ToID, "out", "signing_certificate", time.Time{})
	for _, ce := range certs {
		servers, err := g.Edges(ctx, ce.ToID, "in", "signing_certificate", time.Time{})
		if err != nil || hub.over(assetName(ctx, g, ce.ToID), len(servers), false) {
			continue
		}
		ownW := []graph.WitnessEdge{witnessOf(ie, "FQDN", "FQDN"), witnessOf(ce, "FQDN", "TLSCertificate")}
		for _, se := range servers {
			if se.FromID == ie.ToID {
				continue
			}
			serverW := witnessOf(se, "FQDN", "TLSCertificate")
			label := "same federation signing certificate as " + hostOf(ctx, g, ie.ToID)
			if apex := apexOf(ctx, g, se.FromID); apex != "" && !withinAny(apex, ownDomains) {
				add(apex, SigSharedSigningCert, label, append(ownW, serverW)...)
			}
			users, _ := g.Edges(ctx, se.FromID, "in", "identity_provider", time.Time{})
			for _, ue := range users {
				if apex := apexOf(ctx, g, ue.FromID); apex != "" && !withinAny(apex, ownDomains) {
					add(apex, SigSharedSigningCert, label, append(ownW, serverW, witnessOf(ue, "FQDN", "FQDN"))...)
				}
			}
		}
	}
}

// tenantEdges returns the identity tenant edges of the asset with id in
// direction: the account_id edges to an Identifier of an identity tenant
// type, and the identity_tenant edges an earlier version stored.
func tenantEdges(ctx context.Context, g graph.Graph, id, direction string) []graph.Relation {
	types := semantics.IdentityTenantTypes()
	var out []graph.Relation
	edges, _ := g.Edges(ctx, id, direction, graph.AccountIDLabel, time.Time{})
	for _, e := range edges {
		identID := e.ToID
		if direction == "in" {
			identID = id
		}
		if ident, err := g.GetAsset(ctx, identID); err == nil &&
			slices.Contains(types, graph.ContentString(ident, "id_type")) {
			out = append(out, e)
		}
	}
	legacy, _ := g.Edges(ctx, id, direction, graph.LegacyIdentityTenantLabel, time.Time{})
	return append(out, legacy...)
}

// hostOf is the name of the FQDN with id, or "".
func hostOf(ctx context.Context, g graph.Graph, id string) string {
	a, err := g.GetAsset(ctx, id)
	if err != nil {
		return ""
	}
	return graph.FQDNName(a)
}

// apexOf is the registered domain of the FQDN with id, or "".
func apexOf(ctx context.Context, g graph.Graph, id string) string {
	return graph.RegisteredDomain(hostOf(ctx, g, id))
}
