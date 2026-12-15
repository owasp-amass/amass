// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// ToolDescribeAddress tells what is at a street address.
const ToolDescribeAddress = "describe_address"

// addressCapability is the read-only street-address tool, the same view
// as amass lens address and the explorer's: links is nil without an HTTP
// server to open the explorer.
func addressCapability(runner ai.ToolRunner, links *VizLinks, decide bool) capability {
	desc := "Tell what Amass holds about a street address: where it is on the map and who placed it there, the " +
		"organizations listed at it and which collectors listed each, their identifiers (an EIN, a company " +
		"number) and their websites, a website a place listing names marked as a candidate only, and the " +
		"domains each organization has. An address more than ten organizations are tied to is shared (an " +
		"accountant's, a registered agent's): its organizations are listed but not described, and none is taken " +
		"for its own. It reads what is stored and looks nothing up; to look a new address up, plan an " +
		"enumeration from it. The address is given as stored (100 MAIN ST, ANYTOWN, NY 13500, US), by its ID, or " +
		"by part of it; several matches are returned to choose from."
	if links != nil {
		desc += " Also returns interactive_url, the graph explorer showing the address, valid for eight hours."
	}
	return capability{tier: tierRead, tool: &mcp.Tool{Name: ToolDescribeAddress, Title: "Describe an Amass street address",
		Description: desc,
		InputSchema: map[string]any{"type": "object", "required": []string{"address"}, "additionalProperties": false,
			"properties": map[string]any{
				"address": map[string]any{"type": "string",
					"description": "The street address, its ID, or part of it (100 Main)"}}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct {
				Address string `json:"address"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				d := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
				d.DisallowUnknownFields()
				if err := d.Decode(&a); err != nil {
					return errorResult(err), nil
				}
			}
			if runner.Graph == nil {
				return errorResult(errors.New("no database is configured")), nil
			}
			ctx, cancel := context.WithTimeout(ctx, exploreTimeout)
			defer cancel()

			e := explore.Explorer{Graph: runner.Graph, Schema: runner.Catalog}
			addr, candidates, err := e.FindAddress(ctx, a.Address, searchFieldsOf(runner.Catalog))
			if err != nil {
				return errorResult(err), nil
			}
			if len(candidates) > 0 {
				return jsonResult(map[string]any{"candidates": candidates,
					"next": "Several stored addresses match; ask the user which one, then call describe_address " +
						"with its id."}), nil
			}

			v, err := lens.AtAddress(ctx, runner.Graph, runner.Catalog, addr, lens.LensLimits{})
			if err != nil {
				return errorResult(err), nil
			}
			out := map[string]any{"address": v}
			if links != nil {
				if link, err := links.newLink(addr.ID, ViewExplore, nil, decide); err == nil {
					// the explorer opens on the address's own view
					out["interactive_url"] = link + "#focus=" + addr.ID + "&fill=address"
				}
			}
			return jsonResult(out), nil
		},
	}
}
