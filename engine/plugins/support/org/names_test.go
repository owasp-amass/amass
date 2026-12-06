// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An organization is known by its shown name, its legal name and the names
// it claims; it is searched by each, but not by an acronym of a longer name
// or the same name written another way, and by at most three.
func TestOrganizationNames(t *testing.T) {
	sess := plugintest.NewSession(t)
	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:1", Name: "acme college",
		LegalName: "Acme College"})
	for _, n := range []string{"Acme University", "ACME", "acme university"} {
		if _, err := CreateOrgNameClaim(sess, orgent, n, srcA); err != nil {
			t.Fatal(err)
		}
	}

	// a claim's value is stored once whatever its case, so names are
	// compared without it
	has := func(names []string, want string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, want) })
	}
	names := Names(sess, orgent)
	if len(names) != 3 || names[0] != "acme college" || !has(names, "Acme University") || !has(names, "ACME") {
		t.Errorf("names %v", names)
	}
	if got := SearchNames(sess, orgent); len(got) != 2 || got[0] != "acme college" ||
		!strings.EqualFold(got[1], "Acme University") {
		t.Errorf("search names %v", got)
	}

	if got := searchNames([]string{"OWASP"}); !slices.Equal(got, []string{"OWASP"}) {
		t.Errorf("a one-word name with no longer one was left out: %v", got)
	}
	if got := searchNames([]string{"a one", "b two", "c three", "d four"}); len(got) != maxSearchNames {
		t.Errorf("searched %d names, want at most %d", len(got), maxSearchNames)
	}
}
