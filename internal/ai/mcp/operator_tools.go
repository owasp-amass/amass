// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/secrets"
)

// operatorTools collects the operator tools as capabilities.
type operatorTools struct {
	op     *Operator
	runner ai.ToolRunner
	caps   []capability
}

// operatorCapabilities returns the operator tools as capabilities. Every one
// is operator tier, so the registry serves them only to a connection acting
// as an operator. The tools that collect data or write to the database declare
// their approval step (approve) rather than calling gate themselves, so the
// framework enforces consent; review_proposal keeps its own handler because it
// gates only the decisions that write (approve and retract), not a rejection.
func operatorCapabilities(op *Operator, runner ai.ToolRunner) []capability {
	t := &operatorTools{op: op, runner: runner}
	t.collectionTools()
	t.scopeTools()
	t.documentTools()
	t.reviewTools()
	t.contributeTools()
	t.dataSourceTools()
	t.exportTools()
	return t.caps
}

// add declares a tool that runs directly; a handler error is returned to the
// model as a tool result, as before.
func (t *operatorTools) add(name, title, desc string, schema map[string]any, ann *mcp.ToolAnnotations,
	h func(context.Context, *mcp.CallToolRequest, json.RawMessage) (*mcp.CallToolResult, error)) {
	ann.Title = title
	t.caps = append(t.caps, capability{tier: tierOperator,
		tool: &mcp.Tool{Name: name, Title: title, Description: desc, InputSchema: schema, Annotations: ann},
		handle: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			res, err := h(ctx, req, toolArgs(req))
			if err != nil {
				return errorResult(err), nil
			}

			return res, nil
		}})
}

// approveAction declares a tool whose action always needs the user's
// consent: h validates the call and returns the approval message and the act
// to run, and the registry passes both to gate.
func (t *operatorTools) approveAction(name, title, desc string, schema map[string]any, ann *mcp.ToolAnnotations,
	h func(context.Context, *mcp.CallToolRequest, json.RawMessage) (string,
		func(via string) (*mcp.CallToolResult, error), error)) {
	ann.Title = title
	t.caps = append(t.caps, capability{tier: tierOperator,
		tool:    &mcp.Tool{Name: name, Title: title, Description: desc, InputSchema: schema, Annotations: ann},
		approve: h})
}

// obj is an object input schema with the given properties.
func obj(required []string, props map[string]any) map[string]any {
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		// Clients reject a null required list.
		schema["required"] = required
	}

	return schema
}

// readOnly annotates a tool that only reads.
func readOnly() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}
}

// dataSourceTools are the tools for the engine's data sources and their keys.
func (t *operatorTools) dataSourceTools() {
	op := t.op

	t.add(ToolDataSources, "Amass data sources",
		"List the data sources that need credentials, where each has them (the environment and the credential "+
			"sets in the database's encrypted store) and the fields each needs. Never shows the credentials.",
		obj(nil, map[string]any{}), readOnly(),
		func(context.Context, *mcp.CallToolRequest, json.RawMessage) (*mcp.CallToolResult, error) {
			return dataSourceStatus(op)
		})

	t.add(ToolDataSourceKey, "Link to add a data source key",
		"Create a one-time local link where the user enters credentials for one data source. The credentials go "+
			"straight from the user's browser to the database's encrypted store, never through this conversation.",
		obj([]string{"source"}, map[string]any{"source": map[string]any{"type": "string",
			"description": "The data source name as list_data_sources lists it"},
			"set": map[string]any{"type": "string", "description": "The credential set to store them in, such as " +
				"one client's (lower-case letters, digits, '-' and '_'); shared when not given"}}),
		&mcp.ToolAnnotations{OpenWorldHint: boolPtr(false)},
		func(_ context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct{ Source, Set string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return nil, err
			}
			if op.KeyLinks == nil {
				return nil, errors.New("this server cannot serve key links: it needs a public URL " +
					"(AMASS_MCP_PUBLIC_URL) and the secrets key (AMASS_SECRETS_KEY_FILE or AMASS_SECRETS_KEY; " +
					"'amass secrets new-key' makes one). The operator can also add the key with 'amass secrets set'")
			}

			link, expires, err := op.KeyLinks.New(a.Source, a.Set)
			if err != nil {
				return nil, err
			}

			return jsonResult(map[string]any{"url": link, "expires": expires.Format(time.RFC3339),
				"next": "Give the user this link to open in a browser on the computer running Amass. It works once."}), nil
		})
}

// dataSourceStatus lists the data sources that need credentials: those with
// them and where they are (the environment and the credential sets in the
// secrets store), and those without them with the fields each needs.
func dataSourceStatus(op *Operator) (*mcp.CallToolResult, error) {
	from, err := secrets.Sources(op.Secrets, os.Environ())
	if err != nil {
		return nil, err
	}

	credFrom := map[string][]string{}
	needs := map[string][]string{}
	var with, without []string
	for name, fields := range op.Keyed {
		if p, ok := from[secrets.SourceKey(name)]; ok {
			with = append(with, name)
			credFrom[name] = p
			continue
		}
		without = append(without, name)
		needs[name] = fields
	}
	sort.Strings(with)
	sort.Strings(without)

	return jsonResult(map[string]any{"configured": with, "credentials_from": credFrom,
		"without_credentials": without, "fields_needed": needs,
		"note": "Sources without credentials are skipped. Use add_data_source_key to let the user add a key. A " +
			"session takes a source's credentials from the sets its configuration names (options.secrets), then " +
			"the environment, then the shared set."}), nil
}
