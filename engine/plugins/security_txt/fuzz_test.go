// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"strings"
	"testing"
)

// A security.txt file is what a web server sent: it is read only when it
// names a contact, and every value kept is one line's, without the white
// space around it. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseSecurityTxt(f *testing.F) {
	f.Add("# our policy\nContact: mailto:security@example.com\nContact: https://example.com/report\n" +
		"Expires: 2027-01-01T00:00:00Z\nPreferred-Languages: en, de\nCanonical: https://example.com/.well-known/security.txt\n" +
		"Policy: https://example.com/policy\nHiring: https://example.com/jobs\nAcknowledgements: https://example.com/thanks\n")
	f.Add("CONTACT : tel:+1-315-555-0100\r\nEncryption: openpgp4fpr:0123456789ABCDEF0123456789ABCDEF01234567\r\n")
	f.Add("Policy: https://example.com/policy\n")
	f.Add("Contact:\nContact:   \n:\n::\n")
	f.Add("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:security@example.com\n")
	f.Add(strings.Repeat("Contact: mailto:a@example.com\n", maxValues+9))
	f.Add("")

	f.Fuzz(func(t *testing.T, body string) {
		s := ParseSecurityTxt(body)
		if s == nil {
			return
		}
		if len(s.Contacts) == 0 {
			t.Fatalf("a file that names no contact was read")
		}
		lists := [][]string{s.Contacts, s.Canonical, s.Policy, s.Encryption, s.Acknowledgments, s.Hiring,
			{s.Expires, s.Languages}}
		for _, list := range lists {
			if len(list) > maxValues {
				t.Fatalf("%d values of one field, past the bound of %d", len(list), maxValues)
			}
			for _, v := range list {
				if strings.ContainsAny(v, "\r\n") || v != strings.TrimSpace(v) {
					t.Fatalf("a value was not read alone: %q", v)
				}
				if !strings.Contains(body, v) {
					t.Fatalf("%q is not in the file", v)
				}
			}
		}
		for _, list := range lists[:6] {
			for _, v := range list {
				if v == "" {
					t.Fatalf("an empty value was kept")
				}
			}
		}
	})
}
