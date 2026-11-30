// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import "testing"

func TestCAAAccountURI(t *testing.T) {
	for in, want := range map[string]string{
		`0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/111"`: "https://acme-v02.api.letsencrypt.org/acme/acct/111",
		`0 issuewild "pki.goog; accounturi=urn:x:1; validationmethods=dns-01"`:                     "urn:x:1",
		`0 issue "letsencrypt.org"`:                      "",
		`0 iodef "mailto:security@owasp.org"`:            "",
		`0 issue "letsencrypt.org; validationmethods=a"`: "",
		`garbage`: "",
	} {
		if got := CAAAccountURI(in); got != want {
			t.Errorf("CAAAccountURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDKIMPublicKey(t *testing.T) {
	for in, want := range map[string]string{
		"v=DKIM1; k=rsa; p=MIGfMA0GCSqG":  "MIGfMA0GCSqG",
		`"V=dkim1; p= abc "`:              "abc",
		"v=spf1 include:_spf.example.com": "",
		"v=DKIM1; k=rsa":                  "",
	} {
		if got := DKIMPublicKey(in); got != want {
			t.Errorf("DKIMPublicKey(%q) = %q, want %q", in, got, want)
		}
	}
	if DKIMKeyDigest("MIGf MA0G") != DKIMKeyDigest("MIGfMA0G") || DKIMKeyDigest("a") == DKIMKeyDigest("b") ||
		len(DKIMKeyDigest("a")) != 64 {
		t.Error("DKIMKeyDigest")
	}
}

func TestEmailDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Admin@Mail.OWASP.org": "owasp.org",
		"it@utica.edu":         "utica.edu",
		"no-at-sign":           "",
		"someone@":             "",
	} {
		if got := EmailDomain(in); got != want {
			t.Errorf("EmailDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
