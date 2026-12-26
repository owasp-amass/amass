// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/sessions/scope"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An organization the configuration names is in the session's scope, by its
// name however a source writes it, so the sources of organizations run on it.
func TestConfiguredOrganizationsAreInScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Config().Scope.Organizations = []string{"Acme Holdings Incorporated"}
	sc := scope.CreateFromConfigScope(sess)

	for name, want := range map[string]et.Standing{"acme holdings": et.InScope, "Acme Holdings, Inc.": et.InScope,
		"Acme Holdings Europe": et.Unconsidered, "Globex Corporation": et.Unconsidered} {
		ent := sess.Asset(t, &oamorg.Organization{ID: name, Name: name})
		if got := sc.StandingOf(ent); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// A name the configuration both starts from and keeps out is kept out.
func TestConfiguredBlacklistComesFirst(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Config().Scope.Domains = []string{"example.com", "Example.NET"}
	sess.Config().Scope.Blacklist = []string{"example.net"}
	if got := scope.CreateFromConfigScope(sess).Domains(); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("the scope's domains = %v", got)
	}
}
