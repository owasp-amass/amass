// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bimi

import (
	"strings"
	"testing"
)

// A BIMI record is a TXT record its domain publishes: it is read as one
// only when it says it is, and its logo and evidence are what its tags
// hold, without the white space around them. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseBIMI(f *testing.F) {
	f.Add("v=BIMI1; l=https://www.example.com/logo.svg; a=https://www.example.com/mark.pem")
	f.Add("V = bimi1 ;l=;a=;")
	f.Add("v=BIMI1;l=one;l=two;x;=;a")
	f.Add("v=BIMI2; l=https://www.example.com/logo.svg")
	f.Add("v=spf1 include:example.com -all")
	f.Add(";;;")
	f.Add("")

	f.Fuzz(func(t *testing.T, txt string) {
		r, ok := parseBIMI(txt)
		if !ok && (r.logo != "" || r.evidence != "") {
			t.Fatalf("a record that is no BIMI record was read: %+v", r)
		}
		for _, v := range []string{r.logo, r.evidence} {
			if v != strings.TrimSpace(v) || strings.Contains(v, ";") {
				t.Fatalf("a tag's value was not read alone: %q", v)
			}
			if !strings.Contains(txt, v) {
				t.Fatalf("%q is not in the record", v)
			}
		}
	})
}
