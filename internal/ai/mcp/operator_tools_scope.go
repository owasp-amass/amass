// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// scopeViewMaxOrgs bounds the organization names one enumeration_scope answer
// lists.
const scopeViewMaxOrgs = 100

// scopeViewCounted are the scope's other entry types, counted rather than
// listed.
var scopeViewCounted = []oam.AssetType{oam.FQDN, oam.IPAddress, oam.Netblock, oam.AutonomousSystem,
	oam.StreetAddress}

// scopeTools are the tools that show a running enumeration's scope.
func (t *operatorTools) scopeTools() {
	op := t.op

	t.add(ToolScopeView, "Amass enumeration scope",
		"Show a running enumeration's scope: the organizations in it, and how many domains, IP addresses, "+
			"netblocks, autonomous systems and street addresses it holds. With asset_id, also explain where "+
			"that stored asset stands: what the expansion policy's gate sees (standing), what the asset stands "+
			"as by itself (own), the scope entry it matches exactly (match) or only nearly (near_match, which "+
			"the gate does not count), the admission decision made about it, and whether the gate holds it "+
			"(held: handlers the gate kept from it run only when an admission grows the scope to take it in). "+
			"Use it to find out why a collector did or did not run on an asset.",
		obj([]string{"run_id"}, map[string]any{
			"run_id": map[string]any{"type": "string"},
			"asset_id": map[string]any{"type": "string",
				"description": "A stored asset's database ID, to explain where it stands"},
		}), readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				RunID   string `json:"run_id"`
				AssetID string `json:"asset_id"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &a); err != nil {
					return nil, err
				}
			}
			if op.Collect == nil {
				return nil, errors.New("no engine is configured")
			}
			run, ok := op.Collect.Get(a.RunID)
			if !ok {
				return nil, fmt.Errorf("no enumeration run %s", a.RunID)
			}
			if run.Finished() {
				return nil, fmt.Errorf("enumeration run %s has ended, so its scope is gone", a.RunID)
			}

			out := map[string]any{"run_id": run.ID}
			// the engine answers a type with no entries as not found
			orgs, _ := op.Collect.Scope(ctx, run.ID, oam.Organization)
			out["organizations"], out["organizations_total"] = orgNames(orgs), len(orgs)
			counts := map[string]int{}
			for _, atype := range scopeViewCounted {
				entries, _ := op.Collect.Scope(ctx, run.ID, atype)
				counts[string(atype)] = len(entries)
			}
			out["counts"] = counts

			if id := strings.TrimSpace(a.AssetID); id != "" {
				st, err := op.Collect.Standing(ctx, run.ID, id)
				if err != nil {
					return nil, fmt.Errorf("the standing of asset %s: %w", id, err)
				}
				out["asset_id"], out["standing"] = id, st
			}
			return jsonResult(out), nil
		})
}

// orgNames lists the scope organizations' names, a legal name beside its
// name when they differ, at most scopeViewMaxOrgs.
func orgNames(orgs []oam.Asset) []string {
	out := []string{}
	for _, a := range orgs {
		o, ok := a.(*oamorg.Organization)
		if !ok {
			continue
		}
		name := o.Name
		if o.LegalName != "" && !strings.EqualFold(o.LegalName, o.Name) {
			name += " (" + o.LegalName + ")"
		}
		out = append(out, name)
		if len(out) == scopeViewMaxOrgs {
			break
		}
	}
	return out
}
