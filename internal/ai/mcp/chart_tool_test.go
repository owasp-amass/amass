// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// The chart tool gives the picture and its numbers in words.
func TestChartTool(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	server := httptest.NewServer(NewHTTPServer(runner, readerToken).Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolChart,
		Arguments: map[string]any{"subject": "owasp.org", "kind": "ports", "scheme": "light"}})
	if err != nil {
		t.Fatal(err)
	}
	var png []byte
	var words struct {
		Title string `json:"title"`
		Rows  []struct {
			Label  string    `json:"label"`
			Values []float64 `json:"values"`
		} `json:"rows"`
	}
	for _, c := range res.Content {
		switch v := c.(type) {
		case *mcp.ImageContent:
			if v.MIMEType == "image/png" {
				png = v.Data
			}
		case *mcp.TextContent:
			if err := json.Unmarshal([]byte(v.Text), &words); err != nil {
				t.Fatalf("%v: %s", err, v.Text)
			}
		}
	}
	if res.IsError || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("no PNG came back: %+v", res.Content)
	}
	if !strings.Contains(words.Title, "owasp.org") || len(words.Rows) == 0 || len(words.Rows[0].Values) != 1 {
		t.Errorf("the words: %+v", words)
	}

	// a kind or scheme outside the schema's lists is refused before the
	// tool runs; a subject that is not stored is the tool's own error
	if text, isErr := call(t, cs, ToolChart, map[string]any{"subject": "missing.example", "kind": "ports"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}
