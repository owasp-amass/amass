// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A domain whose registrant is redacted is drawn for the organization that
// publishes it as its official website.
func TestRegistrantOrganizationFallsBackToWebsite(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"acme": {ID: "acme", Type: "Organization", Key: "Acme Widgets Cooperative:acme",
			Content: map[string]any{"name": "Acme Widgets Cooperative"}},
		"acme.example": {ID: "acme.example", Type: "FQDN", Key: "acme.example",
			Content: map[string]any{"name": "acme.example"}},
		"u": {ID: "u", Type: "URL", Key: "https://acme.example/",
			Content: map[string]any{"url": "https://acme.example/", "host": "acme.example", "path": "/"}},
		"other.example": {ID: "other.example", Type: "FQDN", Key: "other.example",
			Content: map[string]any{"name": "other.example"}},
	}, Links: []graph.Relation{
		{ID: "w", FromID: "acme", ToID: "u", Label: "website", Type: "SimpleRelation"},
		{ID: "d", FromID: "u", ToID: "acme.example", Label: "domain", Type: "SimpleRelation"},
	}}

	org, err := registrantOrganization(context.Background(), g, g.Assets["acme.example"])
	if err != nil || org.ID != "acme" {
		t.Fatalf("org = %+v, %v", org, err)
	}
	if _, err := registrantOrganization(context.Background(), g, g.Assets["other.example"]); err == nil {
		t.Error("a domain no organization names found one")
	}
}
