// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package adstxt

import (
	"strings"
	"testing"

	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
)

// An ads.txt or sellers.json file is whatever a web server sent. The fuzz
// tests hold the parsers to what the plugin relies on; the seeds run with
// the other tests, and `go test -fuzz=<name>` searches on.

func FuzzParseAdsTxt(f *testing.F) {
	f.Add("adsystem.example, pub-1234, DIRECT, abc123 # comment\nwww.adsystem.example,pub-1234,direct\n")
	f.Add("OWNERDOMAIN=Example.com.\ncontact=ads@example.com\nCONTACT=https://www.example.com/contact\nsubdomain=a.example.com\n")
	f.Add("adsystem.example, pub-9, RESELLER\nnot a system, 1, DIRECT\nadsystem.example,,DIRECT\na=b,c,DIRECT\n")
	f.Add("www.,1,DIRECT\nadsystem.example.com:8443,2,DIRECT\n..\\..\\x.example.com,3,DIRECT\nuser@adsystem.example.com,4,DIRECT\n")
	f.Add("OWNERDOMAIN=not a domain\nOWNERDOMAIN=example.com\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, data string) {
		const max = 3

		file := parseAdsTxt(data, max)
		if len(file.accounts) > max || len(file.contacts) > maxContacts {
			t.Errorf("%d accounts and %d contacts, more than the limits", len(file.accounts), len(file.contacts))
		}
		seen := map[string]bool{}
		for _, a := range file.accounts {
			// the ad system names a host to read from and a file to keep
			if a.id == "" || strings.TrimSpace(a.id) != a.id || a.system == "" || amassdns.HostName(a.system) != a.system {
				t.Errorf("%+v was kept as an account", a)
			}
			if seen[a.key()] {
				t.Errorf("%+v was kept twice", a)
			}
			seen[a.key()] = true
		}
		if d := file.ownerDomain; d != "" && amassdns.HostName(d) != d {
			t.Errorf("%q was kept as the owner's domain", d)
		}
		for _, c := range file.contacts {
			if c == "" || strings.TrimSpace(c) != c {
				t.Errorf("%q was kept as a contact", c)
			}
		}
	})
}

func FuzzParseSellers(f *testing.F) {
	f.Add(`{"sellers":[{"seller_id":"pub-1234","name":"Example Corp","domain":"example.com","seller_type":"PUBLISHER"},` +
		`{"seller_id":77,"name":"Hidden","is_confidential":1},{"seller_id":"x","is_confidential":true}]}`)
	f.Add(`{"sellers":[{"seller_id":"  ","name":"blank"},{"seller_id":null}]}`)
	f.Add(`{"sellers":{}}`)
	f.Add(``)
	f.Fuzz(func(t *testing.T, data string) {
		sellers, err := parseSellers(strings.NewReader(data))
		if err != nil {
			if sellers != nil {
				t.Errorf("a file that could not be read gave %d sellers", len(sellers))
			}
			return
		}
		for id, s := range sellers {
			if id == "" || id != s.id() || s.confidential() {
				t.Errorf("%q: %+v was kept as a published seller", id, s)
			}
		}
	})
}
