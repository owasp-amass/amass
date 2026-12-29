// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bgptools

import (
	"testing"
)

// An answer from the routing WHOIS server is read for one record, and a
// record names an AS number that exists, an address and the network that
// holds it. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseRecord(f *testing.F) {
	f.Add("AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n" +
		"64496   | 198.51.100.7     | 198.51.100.0/24     | US | ARIN     | 2011-02-01 | Example Network\n")
	f.Add("64496 | 2001:db8::1 | 2001:db8::/32 | | | | Example | with | bars")
	f.Add("-1 | 198.51.100.7 | 198.51.100.0/24 | US | ARIN | 2011-02-01 | Example")
	f.Add("99999999999 | 198.51.100.7 | 198.51.100.0/24 | US | ARIN | 2011-02-01 | Example")
	f.Add("64496 | 198.51.100.7 | 203.0.113.0/24 | US | ARIN | 2011-02-01 | Example")
	f.Add("64496 | nothing | 198.51.100.0/24 | US | ARIN | never | Example")
	f.Add("||||||")
	f.Add("")

	f.Fuzz(func(t *testing.T, data string) {
		r, err := parseRecord(data)
		if (r == nil) == (err == nil) {
			t.Fatalf("a record and an error, or neither: %+v, %v", r, err)
		}
		if err != nil {
			return
		}
		if int64(r.ASN) < 0 || int64(r.ASN) > 4294967295 {
			t.Fatalf("AS%d does not exist", r.ASN)
		}
		if !r.IP.IsValid() || !r.Prefix.IsValid() {
			t.Fatalf("a record without an address or a network: %+v", r)
		}
	})
}
