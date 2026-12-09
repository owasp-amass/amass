// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// accountTokenGraph puts acme.net (an apex of the organization) and
// acme-ops.org on one site-verification token, and acme.net and
// acme-certs.org on one ACME account, and acme.net and acme-mail.org on one
// mail service account; holders more apexes share the token.
func accountTokenGraph(holders int) graphtest.FakeGraph {
	g := relatedDomainsGraph()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	fqdn := func(id, name string) { add(id, "FQDN", name, map[string]any{"name": name}) }
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}

	token := "atlassian-domain-verification=Zx81Qp0Lm2Ns4Tv6Wy8"
	add("token", "Identifier", graph.VerificationTokenType+":"+token, map[string]any{
		"unique_id": graph.VerificationTokenType + ":" + token, "id": token, "id_type": graph.VerificationTokenType})
	account := "https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
	add("account", "Identifier", graph.ACMEAccountType+":"+account, map[string]any{
		"unique_id": graph.ACMEAccountType + ":" + account, "id": account, "id_type": graph.ACMEAccountType})

	add("svc", "Identifier", "service_account:sendgrid:1234567", map[string]any{
		"unique_id": "service_account:sendgrid:1234567", "id": "sendgrid:1234567", "id_type": "service_account"})
	fqdn("fq_acme_mail", "acme-mail.org")
	link("fq_acme_net", "svc", graph.AccountIDLabel)
	link("fq_acme_mail", "svc", graph.AccountIDLabel)
	fqdn("fq_acme_ops", "acme-ops.org")
	fqdn("fq_acme_certs", "acme-certs.org")
	link("fq_acme_net", "token", graph.AccountIDLabel)
	link("fq_acme_ops", "token", graph.AccountIDLabel)
	link("fq_acme_net", "account", graph.AccountIDLabel)
	link("fq_acme_certs", "account", graph.AccountIDLabel)
	for i := 0; i < holders; i++ {
		id := fmt.Sprintf("fq_agency%d", i)
		fqdn(id, fmt.Sprintf("client%d.example", i))
		link(id, "token", graph.AccountIDLabel)
	}
	return g
}

func TestAccountTokenPivot(t *testing.T) {
	got := identitySignals(t, accountTokenGraph(0))
	if !slices.Contains(got["acme-ops.org"], SigSharedVerificationToken) {
		t.Errorf("acme-ops.org: signals %v lack %s", got["acme-ops.org"], SigSharedVerificationToken)
	}
	if !slices.Contains(got["acme-certs.org"], SigSharedACMEAccount) {
		t.Errorf("acme-certs.org: signals %v lack %s", got["acme-certs.org"], SigSharedACMEAccount)
	}
	if !slices.Contains(got["acme-mail.org"], SigSharedServiceAccount) {
		t.Errorf("acme-mail.org: signals %v lack %s", got["acme-mail.org"], SigSharedServiceAccount)
	}

	// a token on more registered domains than the hub limit is an agency's
	limit := relatedHub(SigSharedVerificationToken).Limit
	got = identitySignals(t, accountTokenGraph(limit))
	if slices.Contains(got["acme-ops.org"], SigSharedVerificationToken) {
		t.Errorf("a token shared by %d more domains still counted", limit)
	}
	if !slices.Contains(got["acme-certs.org"], SigSharedACMEAccount) {
		t.Error("the token's hub limit stopped the ACME account signal")
	}
}
