// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestNetworkNamesLabel(t *testing.T) {
	n := NetworkNamesCatalog()
	for registered, want := range map[string]string{
		"utica.edu":       "utica",
		"OWASP.org":       "owasp",
		"acme.co.uk":      "acme",
		"abc.example":     "",
		"cloud.example":   "",
		"network.example": "",
	} {
		if got := n.Label(registered); got != want {
			t.Errorf("Label(%q) = %q, want %q", registered, got, want)
		}
	}
}

func TestNetworkNamesCarries(t *testing.T) {
	n := NetworkNamesCatalog()
	for name, want := range map[string]bool{
		"EXAMPLE-UTICA-01": true,
		"utica_net":        true,
		"UTICANET-1":       false,
		"MUTICA-01":        false,
		"":                 false,
	} {
		if got := n.Carries(name, "utica"); got != want {
			t.Errorf("Carries(%q) = %v, want %v", name, got, want)
		}
	}
	if n.Carries("EXAMPLE-UTICA-01", "") {
		t.Error("an empty label is carried")
	}
}

func TestNetworkNamesSearchPattern(t *testing.T) {
	n := NetworkNamesCatalog()
	for name, want := range map[string]string{
		"EXAMPLE-UTICA-01": "EXAMPLE-UTICA-*",
		"utica-net-7":      "UTICA-NET-*",
		"UTICA-NET":        "UTICA-NET*",
		"UTICA-1":          "",
		"OWASP":            "",
	} {
		if got := n.SearchPattern(name); got != want {
			t.Errorf("SearchPattern(%q) = %q, want %q", name, got, want)
		}
	}
}
