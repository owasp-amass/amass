// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// accountTokenPivot adds the other registered domains whose DNS records name
// one of the accounts the organization's own apex domains name (FQDN
// --account_id--> Identifier):
//   - the same site-verification token (type domain_verification), which a
//     vendor that issues one token per customer account gives every domain
//     the account verified (SigSharedVerificationToken);
//   - the same ACME account their CAA policy binds issuance to (type
//     acme_account, RFC 8657), whose certificates go to one operator
//     (SigSharedACMEAccount);
//   - the same customer account at a mail or DMARC service, named in their
//     CNAME, SPF or DMARC records (semantics.DNSAccountTypes,
//     SigSharedServiceAccount).
//
// An account named by more registered domains than the signal's hub limit is
// a provider's or an agency's and is skipped, and recorded.
func accountTokenPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string, skips *hubSkips,
	add func(string, string, string, ...graph.WitnessEdge)) {
	label := graph.AccountIDLabel
	kinds := []struct{ idType, signal, what string }{
		{graph.VerificationTokenType, SigSharedVerificationToken, "same site-verification token "},
		{graph.ACMEAccountType, SigSharedACMEAccount, "same ACME account "},
	}
	for _, t := range semantics.DNSAccountTypes() {
		kinds = append(kinds, struct{ idType, signal, what string }{t, SigSharedServiceAccount,
			"same service account "})
	}
	for _, k := range kinds {
		hub := signalHub(ctx, g, relatedHub(k.signal), graph.HubSource{Label: label, Direction: "in",
			AssetType: "Identifier", Property: "id_type", Value: k.idType}, k.idType, skips)
		seen := map[string]bool{}
		for _, apexID := range ownApexes {
			edges, err := g.Edges(ctx, apexID, "out", label, time.Time{})
			if err != nil {
				continue
			}
			for _, te := range edges {
				if seen[te.ToID] {
					continue
				}
				seen[te.ToID] = true
				if ident, err := g.GetAsset(ctx, te.ToID); err != nil ||
					graph.ContentString(ident, "id_type") != k.idType {
					continue
				}
				sharedAccount(ctx, g, te, label, k.signal, k.what, ownDomains, hub, add)
			}
		}
	}
}

// sharedAccount adds the registered domains of the other names linked by
// label to the account Identifier te reaches, unless more domains than the
// hub limit name it.
func sharedAccount(ctx context.Context, g graph.Graph, te graph.Relation, label, signal, what string,
	ownDomains []string, hub hubCheck, add func(string, string, string, ...graph.WitnessEdge)) {
	holders, err := g.Edges(ctx, te.ToID, "in", label, time.Time{})
	if err != nil {
		return
	}
	apexes := map[string]graph.Relation{}
	for _, he := range holders {
		if apex := apexOf(ctx, g, he.FromID); apex != "" {
			apexes[apex] = he
		}
	}
	account := assetName(ctx, g, te.ToID)
	if hub.over(account, len(apexes), false) {
		return
	}
	ownW := witnessOf(te, "FQDN", "Identifier")
	for _, apex := range sortedRelationKeys(apexes) {
		if !withinAny(apex, ownDomains) {
			add(apex, signal, what+account, ownW, witnessOf(apexes[apex], "FQDN", "Identifier"))
		}
	}
}
