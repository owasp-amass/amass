// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// A CNAME in a domain's zone that names its account at a mail service links
// the registered domain to the account; one that names no account links
// nothing.
func TestLinkServiceAccount(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "DNS", Confidence: 100}
	host := sess.Asset(t, &oamdns.FQDN{Name: "em1234.example.com"})
	e := &et.Event{Session: sess}

	linkServiceAccount(e, host, semantics.DNSAccountCNAME, "u1234567.wl123.sendgrid.net", src, "DNS")
	linkServiceAccount(e, host, semantics.DNSAccountCNAME, "sendgrid.net", src, "DNS")

	ctx := context.Background()
	ents, err := sess.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": "example.com"})
	if err != nil || len(ents) != 1 {
		t.Fatalf("the registered domain was not stored: %v", err)
	}
	edges, err := sess.DB().OutgoingEdges(ctx, ents[0], time.Time{}, "account_id")
	if err != nil || len(edges) != 1 {
		t.Fatalf("account_id edges = %v, %v", edges, err)
	}
	if hostEdges, _ := sess.DB().OutgoingEdges(ctx, host, time.Time{}, "account_id"); len(hostEdges) != 0 {
		t.Error("the account was linked from the host, not the registered domain")
	}
}

func TestDMARCReportMailboxes(t *testing.T) {
	got := dmarcReportMailboxes("v=DMARC1; p=reject; rua=mailto:RE+abc123xyz@dmarc.postmarkapp.com!10m," +
		"mailto:dmarc@example.com; ruf=mailto:forensic@example.org")
	want := []string{"re+abc123xyz@dmarc.postmarkapp.com", "dmarc@example.com", "forensic@example.org"}
	if !slices.Equal(got, want) {
		t.Errorf("mailboxes = %v, want %v", got, want)
	}
	if d := dmarcReportDomains("v=DMARC1; rua=mailto:a@example.com,mailto:b@example.org"); !slices.Equal(d,
		[]string{"example.com", "example.org"}) {
		t.Errorf("domains = %v", d)
	}
}
