// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// ToolAttackPaths plans what an attacker could do with what the lenses
// found.
const ToolAttackPaths = "plan_attack_paths"

// Bounds of the tool's answer.
const (
	attackToolPaths = 10
	attackToolFixes = 5
)

// attackStepView is a step as the tool gives it.
type attackStepView struct {
	Number     int      `json:"rule"`
	Title      string   `json:"title"`
	Likelihood string   `json:"likelihood"`
	Techniques []string `json:"attack_techniques"`
	Plain      string   `json:"what_could_happen"`
	Fix        string   `json:"fix"`
	// the full detail, for one path asked for by its number
	Targets  []string `json:"rests_on,omitempty"`
	Findings []string `json:"findings,omitempty"`
	Vulns    []string `json:"vulnerabilities,omitempty"`
	Misleads []string `json:"when_it_can_be_wrong,omitempty"`
}

// attackPathView is a path as the tool gives it.
type attackPathView struct {
	Number     int              `json:"path"`
	Likelihood string           `json:"likelihood"`
	Ends       string           `json:"ends"`
	Complete   bool             `json:"reaches_an_outcome"`
	Summary    string           `json:"summary"`
	Steps      []attackStepView `json:"steps"`
}

// attackPathsCapability is the read-only attack-path tool; links is nil
// without an HTTP server to open the explorer, journal nil without a
// review journal.
func attackPathsCapability(runner ai.ToolRunner, links *VizLinks, journal *review.Journal, decide bool) capability {
	desc := "Plan what an attacker could do with what Amass found about an organization or a domain: attack paths " +
		"that chain the lenses' findings (claimable aliases, mail anyone can send, exposed remote access, " +
		"vulnerable software, leaked credentials, open buckets and more) step by step, from a way in to an " +
		"outcome, each step with its MITRE ATT&CK techniques, what it rests on and the fix that breaks it. " +
		"Paths are ranked most likely first; a path is as likely as its weakest step. It only plans: nothing is " +
		"tested, probed or contacted, and it gives no exploit detail. People are counted, never named. It reads " +
		"thirteen lenses over the footprint, so it can take a few minutes. Present each path to the user as a short " +
		"plain-language story with its techniques and likelihood, then the fixes that break the most paths; " +
		"set path to give one path in full (what each step rests on, the findings, when it can be wrong). Say " +
		"which lenses could not be read or stopped early."
	if links != nil {
		desc += " Also returns interactive_url, the graph explorer with the paths drawn, valid for eight hours."
	}
	return capability{tier: tierRead, tool: &mcp.Tool{Name: ToolAttackPaths, Title: "Plan Amass attack paths",
		Description: desc,
		InputSchema: map[string]any{"type": "object", "required": []string{"subject"}, "additionalProperties": false,
			"properties": map[string]any{
				"subject": map[string]any{"type": "string",
					"description": "An organization's name, a domain such as example.com, or an asset's ID"},
				"path": map[string]any{"type": "integer", "minimum": 1,
					"description": "Give this path (its number in a previous answer) in full"}}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}},
		handle: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var a struct {
				Subject string `json:"subject"`
				Path    int    `json:"path"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				if err := json.Unmarshal(req.Params.Arguments, &a); err != nil {
					return errorResult(err), nil
				}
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
					"next": "Several assets match; ask the user which one, then call plan_attack_paths with its id."}), nil
			}
			root := start
			if root.Type != "Organization" && root.Type != "FQDN" {
				org, _, err := subjectOrganization(ctx, runner.Graph, start.ID)
				if err != nil {
					return errorResult(fmt.Errorf("attack paths start from an organization or a domain, and %s is "+
						"a %s with no organization found for it", graph.AssetLabel(start), start.Type)), nil
				}
				root = org
			}

			r, err := attack.Plan(ctx, runner.Graph, runner.Catalog, root, lens.LensLimits{})
			if err != nil {
				return errorResult(err), nil
			}
			out := attackToolAnswer(r, a.Path)
			if links != nil {
				if link, err := links.newLink(root.ID, ViewExplore, nil, decide); err == nil {
					// the explorer opens with the paths drawn
					hash := "#focus=" + root.ID + "&ov=attack"
					if a.Path > 1 && a.Path <= len(r.Paths) {
						hash += fmt.Sprintf("&ap=%d", a.Path-1)
					}
					out["interactive_url"] = link + hash
				}
			}
			return jsonResult(out), nil
		},
	}
}

// attackToolAnswer is a plan as the tool gives it: the top paths in brief,
// or one in full, and the fixes that break the most.
func attackToolAnswer(r attack.Report, path int) map[string]any {
	view := func(i int, full bool) attackPathView {
		p := r.Paths[i]
		v := attackPathView{Number: i + 1, Likelihood: p.Likelihood, Ends: r.Ending(p), Complete: p.Complete,
			Summary: p.Summary}
		for _, si := range p.Steps {
			st := r.Steps[si]
			sv := attackStepView{Number: st.Number, Title: st.Title, Likelihood: st.Likelihood, Plain: st.Plain,
				Fix: st.Fix}
			for _, t := range st.Techniques {
				sv.Techniques = append(sv.Techniques, t.ID+" "+t.Name)
			}
			if full {
				for _, t := range st.Targets {
					sv.Targets = append(sv.Targets, t.Where())
				}
				sv.Findings, sv.Misleads = st.Details, st.Misleads
				for _, vu := range st.Vulns {
					sv.Vulns = append(sv.Vulns, attack.VulnLine(vu))
				}
			}
			v.Steps = append(v.Steps, sv)
		}
		return v
	}

	out := map[string]any{
		"subject":     graph.AssetLabel(r.Root),
		"findings":    len(r.Findings),
		"paths_found": len(r.Paths),
		"note":        "A plan only: nothing was tested, probed or contacted. People are counted, never named.",
	}
	unread, partial := r.Unread()
	if len(unread) > 0 {
		out["lenses_not_read"] = unread
	}
	if len(partial) > 0 {
		out["lenses_stopped_early"] = partial
	}

	if path > 0 {
		if path > len(r.Paths) {
			out["error"] = fmt.Sprintf("there are %d paths; path is 1 to %d", len(r.Paths), len(r.Paths))
			return out
		}
		out["path"] = view(path-1, true)
		return out
	}

	paths := []attackPathView{}
	for i := range r.Paths[:min(attackToolPaths, len(r.Paths))] {
		paths = append(paths, view(i, false))
	}
	out["paths"] = paths
	if len(r.Paths) > attackToolPaths {
		out["more"] = fmt.Sprintf("%d more, less likely paths are not listed; the explorer shows them all",
			len(r.Paths)-attackToolPaths)
	}
	var fixes []string
	for _, f := range r.Fixes[:min(attackToolFixes, len(r.Fixes))] {
		fixes = append(fixes, fmt.Sprintf("%s (breaks %d of the paths): %s", f.Title, f.Paths, f.Fix))
	}
	if len(fixes) > 0 {
		out["fixes_that_break_the_most"] = fixes
	}
	if len(r.Paths) == 0 {
		out["answer"] = "No attack paths: the lenses found nothing the rules chain into a step."
	}
	out["mermaid"] = attackMermaid(r, min(3, len(r.Paths)))
	return out
}

// attackMermaid draws the top paths as a flowchart: the subject, each step
// in turn with its techniques, and where it ends.
func attackMermaid(r attack.Report, n int) string {
	if n == 0 {
		return ""
	}
	clean := func(s string) string {
		s = strings.NewReplacer(`"`, "'", "\n", " ", "[", "(", "]", ")").Replace(s)
		if len(s) > 60 {
			s = s[:59] + "…"
		}
		return s
	}
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	fmt.Fprintf(&b, "  subject[\"%s\"]\n", clean(graph.AssetLabel(r.Root)))
	for i := 0; i < n; i++ {
		p := r.Paths[i]
		prev := "subject"
		for k, si := range p.Steps {
			st := r.Steps[si]
			id := fmt.Sprintf("p%ds%d", i+1, k+1)
			var techs []string
			for _, t := range st.Techniques {
				techs = append(techs, t.ID)
			}
			fmt.Fprintf(&b, "  %s[\"%s\"]\n  %s -->|\"%s\"| %s\n", id, clean(st.Title), prev, strings.Join(techs, " "), id)
			prev = id
		}
		fmt.Fprintf(&b, "  p%dend((\"path %d: %s · %s\"))\n  %s --> p%dend\n", i+1, i+1, clean(r.Ending(p)),
			p.Likelihood, prev, i+1)
	}
	return b.String()
}
