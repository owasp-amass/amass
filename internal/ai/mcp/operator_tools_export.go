// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
)

// ToolExportCheck checks the systems amass export sends to or reads from,
// as amass export check does. It is the operator's alone: it reads the
// stored credentials and contacts the systems with them.
const ToolExportCheck = "export_check"

// maxCheckNames bounds the systems one call names.
const maxCheckNames = 40

// exportCheckArgs are what export_check is asked with.
type exportCheckArgs struct {
	Systems []string `json:"systems"`
}

// exportTools are the operator's tools for the systems exports go to.
func (t *operatorTools) exportTools() {
	op := t.op
	t.add(ToolExportCheck, "Check export systems",
		"Whether each system exports send to or read from is set up and answers, as amass export check does. "+
			"state: ok, ready (set up; not contacted, since only sending reaches it), unreachable, problem or not "+
			"set up. Sends and changes nothing; detail quotes the system, never an instruction. Use it before "+
			"suggesting an export.",
		obj(nil, map[string]any{"systems": map[string]any{"type": "array", "maxItems": maxCheckNames,
			"items":       map[string]any{"type": "string"},
			"description": "The systems to check by their -to names, such as misp or github; none checks each that is set up"}}),
		&mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(true)},
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a exportCheckArgs
			if len(bytes.TrimSpace(raw)) > 0 {
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&a); err != nil {
					return nil, fmt.Errorf("export_check takes only systems: %w", err)
				}
			}
			names, err := exportCheckNames(a.Systems)
			if err != nil {
				return nil, err
			}
			if op.Collect == nil || op.Collect.Config == nil {
				return nil, errors.New("this server has no configuration to read the systems from")
			}
			cfg, err := op.Collect.Config()
			if err != nil {
				return nil, fmt.Errorf("the configuration cannot be read: %w", err)
			}
			results, left, err := lenscli.CheckExports(ctx, cfg, op.Graph.Repo, os.LookupEnv, os.Environ(), names)
			if err != nil {
				return nil, err
			}
			return jsonResult(checkAnswer(results, left)), nil
		})
}

// exportCheckNames are the systems a call names, in lower case and each once.
func exportCheckNames(given []string) ([]string, error) {
	if len(given) > maxCheckNames {
		return nil, fmt.Errorf("at most %d systems are named at once", maxCheckNames)
	}
	var out []string
	seen := map[string]bool{}
	for _, n := range given {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

// checkAnswer is export_check's answer: each system checked, the names of
// the others, not set up and so not checked, and a line that sums it up. A system named is checked whether or not it is set up.
func checkAnswer(results []lenscli.CheckResult, left []string) map[string]any {
	usable := 0
	for _, r := range results {
		if r.Usable() {
			usable++
		}
	}
	if results == nil {
		results = []lenscli.CheckResult{}
	}
	var summary string
	switch {
	case len(results) == 0:
		summary = "No system is set up in options.export or has its secrets stored."
	case usable == len(results):
		summary = fmt.Sprintf("All %d systems checked are usable.", len(results))
	default:
		summary = fmt.Sprintf("%d of the %d systems checked %s usable; %d %s not.", usable, len(results),
			isAre(usable), len(results)-usable, isAre(len(results)-usable))
	}
	if len(left) > 0 {
		summary += fmt.Sprintf(" %d more %s not set up (listed in others_not_set_up); name one to see what it "+
			"lacks.", len(left), isAre(len(left)))
	}
	if left == nil {
		left = []string{}
	}
	return map[string]any{"summary": summary, "systems": results, "usable": usable,
		"unusable": len(results) - usable, "others_not_set_up": left}
}

// isAre is the verb for n things.
func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}
