// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// get_asset gives a status page's components with the page, and nothing
// more for an asset that declares nothing.
func TestGetAssetCarriesDeclarations(t *testing.T) {
	g := graphtest.SampleGraph()
	g.Assets["page"] = graph.Asset{ID: "page", Type: "URL", Key: "https://status.acme.example/",
		Content: map[string]any{"url": "https://status.acme.example/"}}
	g.EvidenceByID = map[string][]graph.Evidence{"page": {graphtest.SimpleProp(semantics.StatusComponentProperty, "API")}}
	runner := ToolRunner{Graph: g, Limits: graph.DefaultLimits()}

	out, err := runner.Run(context.Background(), "get_asset", json.RawMessage(`{"id":"page"}`))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ID       string `json:"id"`
		Declared struct {
			StatusComponents []string `json:"status_components"`
		} `json:"declared"`
	}
	if err := json.Unmarshal(out, &got); err != nil || got.ID != "page" ||
		len(got.Declared.StatusComponents) != 1 || got.Declared.StatusComponents[0] != "API" {
		t.Errorf("get_asset = %s (%v)", out, err)
	}

	out, err = runner.Run(context.Background(), "get_asset", json.RawMessage(`{"id":"b"}`))
	if err != nil || strings.Contains(string(out), "declared") {
		t.Errorf("get_asset of a domain = %s (%v)", out, err)
	}
}
