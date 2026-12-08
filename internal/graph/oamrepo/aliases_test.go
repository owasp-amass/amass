// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// The adapter gives an organization the curated aliases that point at its
// unique_id, each once, and none of another's.
func TestOrganizationAliases(t *testing.T) {
	a := Adapter{Aliases: []graph.OrganizationAlias{
		{Alias: "Acme College", UniqueID: "acme university:1", Source: "test"},
		{Alias: "acme college", UniqueID: "acme university:1", Source: "test"},
		{Alias: "Widget Works", UniqueID: "widget:2", Source: "test"},
	}}
	org := graph.Asset{ID: "7", Type: "Organization", Key: "acme university:1",
		Content: map[string]any{"unique_id": "acme university:1", "name": "acme university"}}
	if got := a.OrganizationAliases(org); !slices.Equal(got, []string{"Acme College"}) {
		t.Errorf("aliases = %v", got)
	}
	if got := graph.AliasesOf(a, org); !slices.Equal(got, []string{"Acme College"}) {
		t.Errorf("AliasesOf = %v", got)
	}
}
