// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"slices"
	"testing"
)

// A crawled page's details list the components its status page reports and
// the subprocessors its list names; each subprocessor selects its
// organization, whose details list the pages that name it.
func TestPageDetailsShowWhatItDeclares(t *testing.T) {
	w := newWorld()
	w.setNode("u1", "URL", "https://status.acme.example/")
	w.setNode("u2", "URL", "https://www.acme.example/legal/subprocessors")
	w.edge("e9", "u1", "domain", "d2")
	w.edge("e10", "u2", "domain", "d2")
	w.edge("e11", "u2", "subprocessor", "org2")
	w.declared["u1"] = obj{"status_components": []any{"API", "Sign-in"}}
	w.declared["u2"] = obj{"subprocessors": []any{obj{"id": "org2", "label": "Example Vendor"}}}
	w.declared["org2"] = obj{"named_by": []any{obj{"id": "u2", "label": "https://www.acme.example/legal/subprocessors"}}}
	p := open(t, w, "focus=u1")

	box := p.details().loc(".declared").first()
	box.expectContains("Status page components")
	if got := box.loc("li").texts(); !slices.Equal(got, []string{"API", "Sign-in"}) {
		t.Errorf("components = %v", got)
	}
	box.expectNotContains("Subprocessors")

	p.load("focus=u2")
	box = p.details().loc(".declared").first()
	box.expectContains("Subprocessors this page names")
	box.role("button", "Example Vendor").first().click()
	p.waitFor(func() (bool, string) {
		return slices.Contains(askedIDs(w, "asset"), "org2"), "the subprocessor was not selected"
	})
	named := p.details().loc(".declared").first()
	named.expectContains("Pages that name it as a subprocessor")
	named.role("button", "https://www.acme.example/legal/subprocessors").expectCount(1)

	// an asset that declares nothing has no such block
	p.load("focus=d1")
	p.details().loc(".declared").expectCount(0)
	p.noProblems()
}
