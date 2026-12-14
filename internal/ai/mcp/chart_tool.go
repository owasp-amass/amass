// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/chart"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// ToolChart draws what a lens finds as a picture.
const ToolChart = "chart"

// chartRow is a chart's row as the tool gives it in words, beside the
// picture, so what it shows can be quoted.
type chartRow struct {
	Label  string    `json:"label"`
	Values []float64 `json:"values"`
}

// chartCapability is the read-only chart tool.
func chartCapability(runner ai.ToolRunner, journal *review.Journal) capability {
	var kinds []string
	for _, k := range chart.Kinds {
		if !k.ExplorerOnly {
			kinds = append(kinds, k.Name+": "+k.Description)
		}
	}
	desc := "Draw a chart of a domain or an organization as a PNG picture, with its numbers in words beside it: " +
		strings.Join(kinds, "; ") + ". Show the picture to the user when you can, and quote its numbers " +
		"from the words; say when it is partial. The same chart is drawn on the command line by " +
		"amass export chart, which also writes SVG and PDF."
	return capability{tier: tierRead, tool: &mcp.Tool{Name: ToolChart, Title: "Chart an Amass domain or organization",
		Description: desc,
		InputSchema: map[string]any{"type": "object", "required": []string{"subject", "kind"},
			"additionalProperties": false,
			"properties": map[string]any{
				"subject": map[string]any{"type": "string",
					"description": "An organization's name, a domain such as example.com, or an asset's ID"},
				"kind": map[string]any{"type": "string", "enum": chart.KindNames(),
					"description": "What is drawn"},
				"scheme": map[string]any{"type": "string", "enum": chart.Schemes,
					"description": "The colour scheme, as the explorer's: dark (the control room, the default), " +
						"graphite or light"}}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct {
				Subject string `json:"subject"`
				Kind    string `json:"kind"`
				Scheme  string `json:"scheme"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				if err := json.Unmarshal(req.Params.Arguments, &a); err != nil {
					return errorResult(err), nil
				}
			}
			kind, err := chart.KindNamed(a.Kind)
			if err == nil && kind.ExplorerOnly {
				err = fmt.Errorf("the %s chart is drawn only in the graph explorer", kind.Name)
			}
			if err != nil {
				return errorResult(err), nil
			}
			scheme, err := chart.SchemeNamed(a.Scheme)
			if err != nil {
				return errorResult(err), nil
			}
			ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(ctx, journal.AdmittedDomains()),
				journal.UnvettedDomains()), attackTimeout)
			defer cancel()

			start, candidates, err := findStart(ctx, runner, a.Subject)
			if err != nil {
				return errorResult(err), nil
			}
			if len(candidates) > 0 {
				return jsonResult(map[string]any{"candidates": candidates,
					"next": "Several assets match; ask the user which one, then call chart with its id."}), nil
			}
			root := start
			if root.Type != "Organization" && root.Type != "FQDN" {
				org, _, err := subjectOrganization(ctx, runner.Graph, start.ID)
				if err != nil {
					return errorResult(fmt.Errorf("a chart is of an organization or a domain, and %s is a %s "+
						"with no organization found for it", graph.AssetLabel(start), start.Type)), nil
				}
				root = org
			}

			c, err := kind.Build(ctx, runner.Graph, runner.Catalog, root, lens.LensLimits{})
			if err != nil {
				return errorResult(err), nil
			}
			var png bytes.Buffer
			if err := chart.Write(&png, c, scheme, chart.FormatPNG); err != nil {
				return errorResult(err), nil
			}
			words := map[string]any{"title": c.Title, "unit": c.Unit, "rows": chartRows(c)}
			if c.Subtitle != "" {
				words["note"] = c.Subtitle
			}
			var series []string
			for _, s := range c.Series {
				if s.Name != "" {
					series = append(series, s.Name)
				}
			}
			if len(series) > 0 {
				words["series"] = series
			}
			data, err := json.MarshalIndent(words, "", "  ")
			if err != nil {
				return errorResult(err), nil
			}
			return &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.ImageContent{Data: png.Bytes(), MIMEType: "image/png"},
				&mcp.TextContent{Text: string(data)},
			}}, nil
		},
	}
}

// chartRows are a chart's rows: each label with its bars' values.
func chartRows(c chart.Chart) []chartRow {
	out := make([]chartRow, len(c.Labels))
	for i, l := range c.Labels {
		out[i] = chartRow{Label: l}
		for _, s := range c.Series {
			out[i].Values = append(out[i].Values, s.Values[i])
		}
	}
	return out
}
