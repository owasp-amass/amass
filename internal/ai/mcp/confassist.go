// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/confighelp"
	"github.com/owasp-amass/amass/v5/resources"
)

// Config assistant tool names.
const (
	ToolDescribeConfig = "describe_config"
	ToolValidateConfig = "validate_config"
	ToolApplyConfig    = "apply_config"
)

// configAssistCapabilities are the config assistant tools. The connected
// assistant is the model: describe_config gives it the schema, current values
// and a starter template; validate_config checks a draft it writes; and
// apply_config, operator tier, writes the draft once the user approves. The
// server runs no model of its own, so these work the same over HTTP and
// stdio. Data source credentials never pass through here: describe_config
// masks them and apply_config refuses a draft that sets any.
func configAssistCapabilities(configFile string) []capability {
	return []capability{
		describeConfigCapability(configFile),
		validateConfigCapability(configFile),
		applyConfigCapability(configFile),
	}
}

// configNote tells the assistant how the config tools fit together.
const configNote = "Draft a complete configuration (start from template for a new one), check it with " +
	"validate_config, then call apply_config with the same content; the user approves the change. Never set data " +
	"source API keys here — they are entered by the operator through add_data_source_key."

func describeConfigCapability(configFile string) capability {
	return capability{tier: tierRead,
		tool: &mcp.Tool{Name: ToolDescribeConfig, Title: "Describe the configuration",
			Description: "The configuration schema (sections, fields with type, default and example), the current " +
				"configuration with credentials masked, and a template. section narrows the fields and the " +
				"current values to a section or a key; include_current and include_template add the whole file " +
				"and the template.",
			InputSchema: map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{
					"section": map[string]any{"type": "string",
						"description": "A section (seed, scope, options, transformations or ai) or a key within " +
							"one, such as options.export.splunk"},
					"include_current": map[string]any{"type": "boolean",
						"description": "With section: also the whole current configuration (default: false)"},
					"include_template": map[string]any{"type": "boolean",
						"description": "With section: also the commented template (default: false)"},
				}},
			Annotations: &mcp.ToolAnnotations{Title: "Describe the configuration", ReadOnlyHint: true,
				IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct {
				Section         string `json:"section"`
				IncludeCurrent  bool   `json:"include_current"`
				IncludeTemplate bool   `json:"include_template"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				if err := json.Unmarshal(req.Params.Arguments, &a); err != nil {
					return errorResult(err), nil
				}
			}

			cat, err := confighelp.Load()
			if err != nil {
				return errorResult(err), nil
			}

			// a section takes its fields; a key, the fields at it and below
			section := strings.TrimSpace(a.Section)
			_, isSection := cat.Sections[section]
			fields := map[string]confighelp.Field{}
			keep := map[string]bool{}
			for _, path := range cat.Paths() {
				f, _ := cat.Lookup(path)
				switch {
				case section == "":
					fields[path] = f
				case isSection && f.Section == section:
					fields[path] = f
					keep[strings.SplitN(path, ".", 2)[0]] = true
				case !isSection && (path == section || strings.HasPrefix(path, section+".")):
					fields[path] = f
					keep[section] = true
				}
			}
			if section != "" && len(fields) == 0 {
				return errorResult(fmt.Errorf("no configuration section or key %q; the sections are %s", section,
					strings.Join(cat.SectionNames(), ", "))), nil
			}

			out := map[string]any{"sections": cat.Sections, "fields": fields, "note": configNote}
			if section == "" || a.IncludeTemplate {
				if tmpl, err := resources.GetResourceFileData("config.yaml"); err == nil {
					out["template"] = string(tmpl)
				}
			}
			if configFile != "" {
				out["current_path"] = configFile
				if files, err := (confighelp.Files{Current: configFile}).List(); err == nil && len(files) > 1 {
					names := make([]string, 0, len(files))
					for _, f := range files {
						names = append(names, f.Name)
					}
					out["saved_files"] = names
				}
				if raw, err := os.ReadFile(configFile); err == nil {
					safe, rerr := confighelp.RedactSecrets(string(raw))
					if rerr != nil {
						// Show nothing rather than risk leaking an unparsed secret.
						out["current_error"] = "the current configuration could not be read safely"
					} else if section == "" || a.IncludeCurrent {
						out["current"] = safe
					} else {
						paths := make([]string, 0, len(keep))
						for p := range keep {
							paths = append(paths, p)
						}
						sort.Strings(paths)
						if part, kerr := confighelp.Keep(safe, paths); kerr == nil {
							out["current"] = part
						}
					}
				}
			}

			return jsonResult(out), nil
		}}
}

func validateConfigCapability(configFile string) capability {
	return capability{tier: tierRead,
		tool: &mcp.Tool{Name: ToolValidateConfig, Title: "Validate a configuration",
			Description: "Check a complete configuration draft with the real loader and show its difference from the " +
				"current one, changing nothing. Use before apply_config.",
			InputSchema: map[string]any{"type": "object", "required": []string{"content"},
				"additionalProperties": false, "properties": map[string]any{"content": map[string]any{"type": "string",
					"description": "The complete configuration file to check, in YAML"}}},
			Annotations: &mcp.ToolAnnotations{Title: "Validate a configuration", ReadOnlyHint: true,
				IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct{ Content string }
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				if err := json.Unmarshal(req.Params.Arguments, &a); err != nil {
					return errorResult(err), nil
				}
			}

			out := map[string]any{}
			edit := confighelp.ProposedEdit{Content: a.Content, Path: configFile}
			if err := edit.Validate(); err != nil {
				out["valid"] = false
				out["error"] = err.Error()
			} else {
				out["valid"] = true
				if w := edit.Warnings(); len(w) > 0 {
					out["warnings"] = w
				}
			}
			if confighelp.ContainsSecrets(a.Content) {
				out["contains_secrets"] = true
				out["note"] = "Remove the data source credentials: apply_config will refuse them. The operator " +
					"adds keys through add_data_source_key."
			}
			if diff := configDiff(configFile, a.Content); diff != "" {
				out["diff"] = diff
			}

			return jsonResult(out), nil
		}}
}

func applyConfigCapability(configFile string) capability {
	return capability{tier: tierOperator,
		tool: &mcp.Tool{Name: ToolApplyConfig, Title: "Apply a configuration",
			Description: "Write a complete, validated configuration draft to the configuration file after the user " +
				"approves the exact difference. Never include credentials.",
			InputSchema: map[string]any{"type": "object", "required": []string{"content"},
				"additionalProperties": false, "properties": map[string]any{
					"content":   map[string]any{"type": "string", "description": "The complete configuration file, in YAML"},
					"summary":   map[string]any{"type": "string", "description": "A one-line description of the change"},
					"rationale": map[string]any{"type": "string", "description": "Why the change is made and its trade-offs"}}},
			Annotations: &mcp.ToolAnnotations{Title: "Apply a configuration", DestructiveHint: boolPtr(true),
				OpenWorldHint: boolPtr(false)}},
		approve: func(_ context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (string,
			func(via string) (*mcp.CallToolResult, error), error) {
			var a struct {
				Content   string
				Summary   string
				Rationale string
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", nil, err
			}
			if configFile == "" {
				return "", nil, errors.New("this server has no configuration file to write; set -config")
			}
			if confighelp.ContainsSecrets(a.Content) {
				return "", nil, errors.New("the configuration sets data source credentials; remove them and have " +
					"the operator add keys through add_data_source_key")
			}

			// the passwords describe_config hides are the file's own
			content, err := withFilePasswords(configFile, a.Content)
			if err != nil {
				return "", nil, err
			}
			edit := confighelp.ProposedEdit{Summary: a.Summary, Rationale: a.Rationale, Content: content,
				Path: configFile}
			if err := edit.Validate(); err != nil {
				return "", nil, err
			}

			var b strings.Builder
			if a.Summary != "" {
				fmt.Fprintf(&b, "%s\n\n", a.Summary)
			}
			fmt.Fprintf(&b, "Write this configuration to %s?", configFile)
			if diff := configDiff(configFile, a.Content); diff != "" {
				fmt.Fprintf(&b, "\n\nChanges:\n%s", diff)
			}

			return b.String(), func(string) (*mcp.CallToolResult, error) {
				if err := edit.Apply(configFile); err != nil {
					return nil, err
				}

				return jsonResult(map[string]any{"written": configFile, "summary": a.Summary,
					"next": "The new configuration applies to the next enumeration."}), nil
			}, nil
		}}
}

// withFilePasswords is a configuration written from the file as it is shown,
// with its passwords hidden, with those passwords put back.
func withFilePasswords(configFile, content string) (string, error) {
	current, err := os.ReadFile(configFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return confighelp.RestoreSecrets(content, string(current))
}

// configDiff returns a readable, credential-masked difference between the
// current configuration file and a proposed one, or "" when it cannot be
// computed. Both sides are masked so no secret appears in a diff shown to the
// model or the user.
func configDiff(configFile, proposed string) string {
	var current string
	if configFile != "" {
		if raw, err := os.ReadFile(configFile); err == nil {
			current = string(raw)
		}
	}

	safeCurrent, err := confighelp.RedactSecrets(current)
	if err != nil {
		safeCurrent = ""
	}

	safeProposed, err := confighelp.RedactSecrets(proposed)
	if err != nil {
		safeProposed = proposed
	}

	diff := confighelp.Diff(safeCurrent, safeProposed)
	// a password that changes reads the same on both sides once hidden
	if notes := confighelp.PasswordChanges(current, proposed); len(notes) > 0 {
		diff += strings.Join(notes, "\n") + "\n"
	}
	return diff
}
