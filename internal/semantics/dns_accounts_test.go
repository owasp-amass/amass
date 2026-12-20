// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestDNSAccount(t *testing.T) {
	for _, tc := range []struct{ record, value, want string }{
		{DNSAccountCNAME, "u1234567.wl123.sendgrid.net.", "sendgrid:1234567"},
		{DNSAccountCNAME, "s1.domainkey.u1234567.wl123.sendgrid.net", "sendgrid:1234567"},
		{DNSAccountSPFInclude, "8765432.spf04.hubspotemail.net", "hubspot:8765432"},
		{DNSAccountDMARCMailbox, "0123456789abcdef0123456789abcdef@dmarc-reports.cloudflare.net",
			"cloudflare-dmarc:0123456789abcdef0123456789abcdef"},
		{DNSAccountDMARCMailbox, "re+abc123xyz@dmarc.postmarkapp.com", "postmark-dmarc:abc123xyz"},
		{DNSAccountCNAME, "ABCD1234EFGH.stspg-customer.com.", "statuspage:abcd1234efgh"},
	} {
		_, got, ok := DNSAccount(tc.record, tc.value)
		if !ok || got != tc.want {
			t.Errorf("%s %q: %q %v, want %q", tc.record, tc.value, got, ok, tc.want)
		}
	}
	// a provider's shared host, or a value read as the wrong kind, names no account
	for _, tc := range []struct{ record, value string }{
		{DNSAccountCNAME, "sendgrid.net"},
		{DNSAccountSPFInclude, "sendgrid.net"},
		{DNSAccountSPFInclude, "u1234567.wl123.sendgrid.net"},
		{DNSAccountDMARCMailbox, "dmarc@example.com"},
		{DNSAccountCNAME, "stspg-customer.com"},
		{DNSAccountSPFInclude, "stspg-customer.com"},
	} {
		if _, got, ok := DNSAccount(tc.record, tc.value); ok {
			t.Errorf("%s %q named the account %q", tc.record, tc.value, got)
		}
	}
	if got := DNSAccountOf("statuspage", DNSAccountCNAME, "abcd1234efgh.stspg-customer.com"); got != "abcd1234efgh" {
		t.Errorf("statuspage account = %q", got)
	}
	if got := DNSAccountOf("statuspage", DNSAccountCNAME, "u1234567.wl123.sendgrid.net"); got != "" {
		t.Errorf("another provider's account was read as Statuspage's: %q", got)
	}
	if types := DNSAccountTypes(); len(types) != 1 || types[0] != "service_account" {
		t.Errorf("types = %v", types)
	}
}
