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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/graph"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
)

// collectionTools are the tools that plan, start, watch and stop enumerations.
func (t *operatorTools) collectionTools() {
	target := map[string]any{"type": "string",
		"description": "A domain, IP address, CIDR range or AS number (AS15169)"}
	mode := map[string]any{"type": "string", "enum": []string{string(collect.Passive), string(collect.Active)},
		"description": "passive (default): data sources only; active: also probes the target's hosts"}
	also := map[string]any{"type": "array", "maxItems": collect.MaxAlso,
		"items":       map[string]any{"type": "string"},
		"description": "More targets for the same run: domains, IP addresses, CIDR ranges or AS numbers"}
	expand := map[string]any{"type": "boolean",
		"description": "Also collect what the engine attributes to the targets' organization (default false)"}
	bruteForce := map[string]any{"type": "boolean",
		"description": "Guess subdomains from a wordlist (active only; default false). Only when the user asks: " +
			"it greatly adds to the work and queries."}
	alterations := map[string]any{"type": "boolean",
		"description": "Permute found names to find more (active only; default false). Only when the user asks."}
	iface := map[string]any{"type": "string", "maxLength": 64,
		"description": "The engine host's interface or address for the run's traffic. Only when the user asks."}
	activeRoute := map[string]any{"type": "string", "maxLength": 256,
		"description": "An interface or proxy URL (socks5h://tor:9050) for active traffic, which never falls back " +
			"to direct. No password here. Only when the user asks."}
	activeUDPRoute := map[string]any{"type": "string", "maxLength": 64,
		"description": "Interface for active UDP when active_route is a proxy (TCP only). Only when the user asks."}
	configFile := map[string]any{"type": "string", "maxLength": 80,
		"description": "A saved configuration file for the run, by name (describe_config lists them). Only when " +
			"the user asks; the one in use otherwise."}
	phone := map[string]any{"type": "string",
		"description": "Pivot from a phone number to its organizations' domains (one of target, phone, address)"}
	address := map[string]any{"type": "string",
		"description": "Pivot from a street address to its organizations' domains; a shared address goes to " +
			"review (one of target, phone, address)"}
	op, runner := t.op, t.runner

	t.add(ToolPlanEnumeration, "Plan an enumeration",
		"What an enumeration would do, without starting it: scope, methods, effects, and the plan_id "+
			"start_enumeration needs. A phone or address in place of a target pivots to the organizations it "+
			"resolves to and their registered domains.",
		obj(nil, map[string]any{"target": target, "mode": mode, "also": also, "expand": expand,
			"brute_force": bruteForce, "alterations": alterations, "interface": iface, "active_route": activeRoute,
			"active_udp_route": activeUDPRoute, "config_file": configFile, "phone": phone, "address": address}),
		readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				Target string
				Mode   string
				Also   []string
				planArgs
				Phone   string
				Address string
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return nil, err
			}
			if err := oneSeed(a.Target, a.Phone, a.Address); err != nil {
				return nil, err
			}

			if err := op.knowsConfig(a.ConfigFile); err != nil {
				return nil, err
			}
			plan, err := enumerationPlan(ctx, runner, a.Target, a.Phone, a.Address, a.Mode, a.Also,
				a.options())
			if err != nil {
				return nil, err
			}
			if plan.Status != collect.StatusApprovalRequired {
				// A pivot that resolved organizations but cannot be enumerated
				// (a shared address, or no domains yet) still shows them, so the
				// user can pick a target; a direct target that is unsupported is
				// an error as before.
				if plan.Pivot != nil {
					return jsonResult(map[string]any{"plan": plan, "next": plan.Reason}), nil
				}
				return nil, errors.New("cannot enumerate this target: " + plan.Reason)
			}

			next := "Show the user the scope and effects, then call start_enumeration with the same target, " +
				"mode, also, expand, brute_force, alterations, interface, active routes and config_file, and this plan_id. The user " +
				"is asked to approve it."
			if plan.Pivot != nil {
				next = "Show the user the phone/address, the organizations it resolved to and the domains to be " +
					"enumerated, then call start_enumeration with the same phone or address, mode, expand, " +
					"brute_force, alterations, interface, active routes and config_file, and this plan_id. The user is asked to approve it."
			}
			return jsonResult(map[string]any{"plan": plan, "next": next}), nil
		})

	t.approveAction(ToolStartEnumeration, "Start an enumeration",
		"Start a planned enumeration (plan_id), which collects from the Internet into the Asset Database. The user "+
			"approves it first.",
		obj([]string{"plan_id"}, map[string]any{"target": target, "mode": mode, "also": also,
			"expand": expand, "brute_force": bruteForce, "alterations": alterations, "interface": iface,
			"active_route": activeRoute, "active_udp_route": activeUDPRoute, "config_file": configFile, "phone": phone, "address": address,
			"plan_id": map[string]any{
				"type":        "string",
				"description": "The plan_id plan_enumeration returned",
			}}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(true)},
		func(ctx context.Context, req *mcp.CallToolRequest, raw json.RawMessage) (string,
			func(via string) (*mcp.CallToolResult, error), error) {
			var a struct {
				Target string
				Mode   string
				Also   []string
				planArgs
				Phone   string
				Address string
				PlanID  string `json:"plan_id"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", nil, err
			}
			if err := oneSeed(a.Target, a.Phone, a.Address); err != nil {
				return "", nil, err
			}
			if op.Collect == nil {
				return "", nil, errors.New("this server cannot start enumerations: no engine is configured")
			}

			if err := op.knowsConfig(a.ConfigFile); err != nil {
				return "", nil, err
			}
			plan, err := enumerationPlan(ctx, runner, a.Target, a.Phone, a.Address, a.Mode, a.Also,
				a.options())
			if err != nil {
				return "", nil, err
			}
			if plan.Status != collect.StatusApprovalRequired {
				return "", nil, errors.New("cannot enumerate this: " + plan.Reason)
			}
			if a.PlanID != plan.ID {
				return "", nil, errors.New("plan_id does not match this request; call plan_enumeration again and " +
					"show the user the new plan (a pivot's resolved domains can change as data is collected)")
			}

			msg := fmt.Sprintf("Start %s?\n\n%s", planArticle(plan), plan.Effects)
			if plan.Pivot != nil {
				msg = fmt.Sprintf("Start %s?\n\n%s\n\n%s", planArticle(plan), pivotApprovalText(plan.Pivot),
					plan.Effects)
			}
			return msg, func(via string) (*mcp.CallToolResult, error) {
				sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
				defer cancel()
				run, err := op.Collect.Start(sctx, plan, approver(req, via))
				if err != nil {
					return nil, err
				}

				next := "Check progress with enumeration_status; runs end on their own when the work is done."
				if run.Joined {
					next = "Another engine on the database was already enumerating this scope, so this run " +
						"joined its job (" + run.Job + ") and works under that job's configuration, sharing " +
						"its work. Tell the user. " + next
				}
				return jsonResult(map[string]any{"run": shownRun(run), "next": next}), nil
			}, nil
		})

	t.add(ToolEnumerationStatus, "Enumeration status",
		"To see whether an enumeration finished: the database's runs, latest first, with their progress; "+
			"elsewhere marks one this server did not start (amass enum, say) and cannot stop, ended_early one that "+
			"stopped before its work was done, and stalled a running one that makes no progress. run_id gives one in full: its workers and model calls, and once finished, what changed "+
			"since it started.",
		obj(nil, map[string]any{
			"run_id": map[string]any{"type": "string", "description": "Show this one run in full."},
			"target": map[string]any{"type": "string",
				"description": "List only the runs whose scope holds this domain, address, range or AS number."},
		}), readOnly(),
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				RunID  string `json:"run_id"`
				Target string `json:"target"`
			}
			if len(raw) > 0 {
				if err := graph.DecodeStrict(raw, &a); err != nil {
					return nil, err
				}
			}
			if op.Collect == nil {
				return nil, errors.New("no engine is configured")
			}
			if a.RunID == "" {
				return jsonResult(map[string]any{"runs": runRows(op.Collect.AllRuns(), a.Target, time.Now())}), nil
			}

			run, ok := op.Collect.Get(a.RunID)
			if !ok {
				return nil, fmt.Errorf("no enumeration run %s", a.RunID)
			}

			out := map[string]any{"run": shownRun(run)}
			if o := run.Outcome(); o != "" {
				out["ended_early"] = o
			}
			if s := run.Stalled(time.Now()); s != "" {
				out["stalled"] = s
			}
			if run.Finished() && runner.Graph != nil {
				out["changes_since_start"] = changesSinceStart(ctx, runner, run)
			}
			// the engine sessions sharing the run's job, when engines share work
			if ws, err := op.Collect.Workers(ctx, run.ID); err == nil && len(ws) > 0 {
				var calls int64
				for _, w := range ws {
					calls += w.ModelCalls
				}
				out["workers"], out["model_calls"] = ws, calls
			}
			// Surface the proposals awaiting review and the decisions the
			// classifier applied, so the assistant can present them without the
			// user knowing to ask. Reported while the run is still going too (the
			// incremental attribution pass records them mid-run), so a watching
			// assistant can raise them in near real time, not only at the end.
			if op.Journal != nil {
				// Both counts cover this run only; list_proposals with pending
				// true shows the journal's whole backlog.
				if s, err := lenscli.PendingProposalsSince(op.Journal, run.StartedAt); err == nil && s.Total > 0 {
					out["pending_proposals"] = s
				}
				// Surface what the AI applied, and rejected, automatically
				// during this run, so the assistant can tell the user what it
				// decided on its own, not only what awaits review.
				if a, err := lenscli.AppliedByAISummary(op.Journal,
					func(at time.Time) bool { return !at.Before(run.StartedAt) }, entityExists(ctx, runner.Graph)); err == nil && !a.Empty() {
					out["applied_by_ai"] = a
				}
			}

			return jsonResult(out), nil
		})

	t.add(ToolStopEnumeration, "Stop an enumeration",
		"End a running enumeration. Other engines sharing its job carry on.",
		obj([]string{"run_id"}, map[string]any{"run_id": map[string]any{"type": "string"}}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)},
		func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				RunID string `json:"run_id"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return nil, err
			}
			if op.Collect == nil {
				return nil, errors.New("no engine is configured")
			}

			run, err := op.Collect.Stop(ctx, a.RunID)
			if err != nil {
				return nil, err
			}

			return jsonResult(map[string]any{"run": shownRun(run)}), nil
		})

	t.approveAction(ToolWatchTarget, "Watch a target",
		"Re-run a planned enumeration (plan_id) on a schedule, so the target's changes are collected. The user "+
			"approves it once; it runs until stop_watch.",
		obj([]string{"target", "plan_id", "every_hours"}, map[string]any{"target": target, "mode": mode,
			"also": also, "expand": expand, "brute_force": bruteForce, "alterations": alterations,
			"interface": iface, "active_route": activeRoute, "active_udp_route": activeUDPRoute, "config_file": configFile,
			"plan_id": map[string]any{
				"type":        "string",
				"description": "The plan_id plan_enumeration returned",
			},
			"every_hours": map[string]any{"type": "integer", "minimum": int(collect.MinWatchInterval.Hours()),
				"maximum": 24 * 90, "description": "Hours between runs, such as 24 for daily or 168 for weekly"}}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(true)},
		func(_ context.Context, req *mcp.CallToolRequest, raw json.RawMessage) (string,
			func(via string) (*mcp.CallToolResult, error), error) {
			var a struct {
				Target string
				Mode   string
				Also   []string
				planArgs
				PlanID     string `json:"plan_id"`
				EveryHours int    `json:"every_hours"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", nil, err
			}
			if op.Watches == nil {
				return "", nil, errors.New("this server cannot keep watches")
			}

			if err := op.knowsConfig(a.ConfigFile); err != nil {
				return "", nil, err
			}
			plan := planFor(a.Target, a.Mode, a.Also, a.options())
			if plan.Status != collect.StatusApprovalRequired {
				return "", nil, errors.New("cannot enumerate this target: " + plan.Reason)
			}
			if a.PlanID != plan.ID {
				return "", nil, errors.New("plan_id does not match this target, mode, also, expand, brute_force, " +
					"alterations, interface, active routes and config_file; call plan_enumeration again")
			}

			every := time.Duration(a.EveryHours) * time.Hour
			msg := fmt.Sprintf("Run %s every %d hours, starting now, until the watch is stopped?\n\n%s",
				planArticle(plan), a.EveryHours, plan.Effects)
			return msg, func(via string) (*mcp.CallToolResult, error) {
				w, err := op.Watches.Add(plan, every, approver(req, via))
				if err != nil {
					return nil, err
				}

				return jsonResult(map[string]any{"watch": w,
					"next": "The first run starts within a minute. list_watches shows what each run found."}), nil
			}, nil
		})

	t.add(ToolListWatches, "List watches",
		"The watched targets: scope, schedule, next run, and what the last run found.",
		obj(nil, map[string]any{}), readOnly(),
		func(context.Context, *mcp.CallToolRequest, json.RawMessage) (*mcp.CallToolResult, error) {
			if op.Watches == nil {
				return nil, errors.New("this server cannot keep watches")
			}

			return jsonResult(map[string]any{"watches": op.Watches.List()}), nil
		})

	t.add(ToolStopWatch, "Stop a watch",
		"Stop watching a target; a run it started finishes.",
		obj([]string{"watch_id"}, map[string]any{"watch_id": map[string]any{"type": "string"}}),
		&mcp.ToolAnnotations{DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)},
		func(_ context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, error) {
			var a struct {
				WatchID string `json:"watch_id"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return nil, err
			}
			if op.Watches == nil {
				return nil, errors.New("this server cannot keep watches")
			}

			w, err := op.Watches.Remove(a.WatchID)
			if err != nil {
				return nil, err
			}

			return jsonResult(map[string]any{"removed": w}), nil
		})
}

// knowsConfig reports why a saved configuration cannot be used for a run,
// before anyone is asked to approve one.
func (op *Operator) knowsConfig(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	if op.Collect == nil || op.Collect.ConfigFile == nil {
		return errors.New("this server has no saved configurations")
	}
	_, err := op.Collect.ConfigFile(strings.TrimSpace(name))
	return err
}

// shownRun is a run as a tool answers with it: its plan reads as approved,
// since a run starts only once the user approves its plan, and a plan that
// still said approval_required would read as waiting for it.
func shownRun(r collect.Run) shownRunFields {
	if r.Plan.Status == collect.StatusApprovalRequired {
		r.Plan.Status = collect.StatusApproved
	}
	out := shownRunFields{Run: r}
	out.Completed, out.Total = itemCounts(r)
	return out
}

// shownRunFields is a run whose counts of its work are left out when they
// are not known.
type shownRunFields struct {
	collect.Run
	Completed *int `json:"work_items_completed,omitempty"`
	Total     *int `json:"work_items_total,omitempty"`
}
