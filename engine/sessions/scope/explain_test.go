// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An organization that matches a scope organization only nearly is
// explained as such: the gate does not count it, and a handler kept from it
// leaves it held.
func TestExplainStanding(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddOrgByName("Acme Widgets")
	ex, ok := sess.Scope().(et.StandingExplainer)
	if !ok {
		t.Fatal("the scope cannot explain standings")
	}

	exact := sess.Asset(t, &oamorg.Organization{ID: "acme:1", Name: "acme widgets"})
	if r := ex.Explain(exact); r.Standing != et.InScope || r.Match != "Organization Acme Widgets" || r.NearMatch != "" {
		t.Errorf("an exact match = %+v", r)
	}

	near := sess.Asset(t, &oamorg.Organization{ID: "acme:2", Name: "acme widgits"})
	sess.Scope().Hold(near)
	r := ex.Explain(near)
	if r.Standing != et.Unconsidered || r.Own != et.Unconsidered || r.Match != "" ||
		r.NearMatch != "Organization Acme Widgets" || r.NearAccuracy != 90 || !r.Held {
		t.Errorf("a near match = %+v", r)
	}

	other := sess.Asset(t, &oamorg.Organization{ID: "other:1", Name: "other things"})
	if r := ex.Explain(other); r.Match != "" || r.NearMatch != "" || r.Held || r.Admission != nil {
		t.Errorf("an outside organization = %+v", r)
	}
}
