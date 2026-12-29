// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package routing

import (
	"strings"
	"testing"
)

// The answers below come from routing registries and from RIPEstat. A
// route object is kept only whole: a network by its first address, an AS
// number, a maintainer and the registry that holds it. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseRPSL(f *testing.F) {
	f.Add("% a remark\n\nroute:          198.51.100.0/24\ndescr:          Example\norigin:         AS64496\n" +
		"mnt-by:         MAINT-EXAMPLE, MAINT-OTHER\nsource:         RADB\n\n" +
		"route6:         2001:db8::/32\norigin:         as64497\nmnt-by:         maint-six\nsource:         ripe\n")
	f.Add("route: 198.51.100.77/24\norigin: AS64496\n+ continued\n  continued\nmnt-by: M\nsource: X")
	f.Add("route: 198.51.100.0/24\norigin: AS0\nmnt-by: M\nsource: X\n")
	f.Add("route: 198.51.100.0/24\norigin: AS-SET\nmnt-by: M\nsource: X\n")
	f.Add("aut-num: AS64496\nmnt-by: M\nsource: X\n")
	f.Add("route:\norigin:\nmnt-by: ,, ,\nsource:\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, text string) {
		for _, o := range parseRPSL(text) {
			if !o.valid() {
				t.Fatalf("a route object that is not whole: %+v", o)
			}
			if o.prefix != o.prefix.Masked() {
				t.Fatalf("a network not by its first address: %v", o.prefix)
			}
			if o.source != strings.ToUpper(o.source) || strings.TrimSpace(o.source) != o.source {
				t.Fatalf("a registry as written: %q", o.source)
			}
			for _, m := range o.maintainers {
				if m == "" || m != strings.ToUpper(m) || strings.ContainsAny(m, ", \n") {
					t.Fatalf("a maintainer as %q", m)
				}
			}
		}
	})
}

// RIPEstat's answers are JSON: whatever they hold, what is read of them is
// networks, AS numbers and counts, or an error.
func FuzzParseRIPEstat(f *testing.F) {
	f.Add([]byte(`{"data":{"prefixes":[{"prefix":"198.51.100.0/24","timelines":[{"starttime":"2026-01-01T00:00:00",` +
		`"endtime":"2026-12-01T00:00:00"}]},{"prefix":"bogus"}]}}`))
	f.Add([]byte(`{"data":{"records":[[{"key":"route","value":"198.51.100.0/24"},{"key":"origin","value":"AS64496"},` +
		`{"key":"mnt-by","value":"MAINT-EXAMPLE"},{"key":"source","value":"RADB"}]]}}`))
	f.Add([]byte(`{"data":{"status":"valid","validating_roas":[{"origin":"64496","prefix":"198.51.100.0/24",` +
		`"max_length":24,"validity":"valid"}]}}`))
	f.Add([]byte(`{"data":null}`))
	f.Add([]byte(`{"data":{"prefixes":"none","records":7,"validating_roas":{}}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if a, err := parseAnnounced(data); err == nil {
			if a.withdrawn < 0 || a.unreadable < 0 {
				t.Fatalf("counts below nothing: %+v", a)
			}
			for _, p := range a.prefixes {
				if !p.IsValid() {
					t.Fatalf("a network that is none: %v", p)
				}
			}
		}
		if objects, err := parseStatWhois(data); err == nil {
			for _, o := range objects {
				if !o.valid() {
					t.Fatalf("a route object that is not whole: %+v", o)
				}
			}
		}
		if _, roas, err := parseRPKIValidation(data); err == nil {
			for _, r := range roas {
				if !r.prefix.IsValid() {
					t.Fatalf("an authorization for no network: %+v", r)
				}
			}
		}
	})
}
