// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"fmt"
	"sort"
	"strings"
)

// groupTitles name the groups of rules in the documentation.
var groupTitles = map[string]string{GroupWayIn: "Ways in", GroupMovingOn: "Moving on", GroupOutcome: "Outcomes"}

// RulesMarkdown documents the attack-path catalog: docs/ai/ATTACK_RULES.md.
func RulesMarkdown() string {
	c, err := Rules()
	if err != nil {
		return "The attack-path catalog does not load: " + err.Error() + "\n"
	}
	var b strings.Builder
	b.WriteString("# Attack-path rules\n\n")
	b.WriteString("<!-- Generated from internal/semantics/attack_rules.json. Edit that file, not this one. -->\n\n")
	b.WriteString("Amass chains the findings its lenses already make into attack paths: what an attacker could do " +
		"with them, step by step, from a way in to an outcome. The paths only describe; nothing tests, probes or " +
		"contacts anything, and every step rests on a lens finding. A path is as likely as its weakest step; paths " +
		"are ranked by likelihood, then impact. People are counted, never named. See ATTACK_PATHS_DESIGN.md for the " +
		"design.\n\n")

	b.WriteString("## States and outcomes\n\n| Name | Meaning | Impact |\n| --- | --- | --- |\n")
	states := make([]string, 0, len(c.States))
	for s := range c.States {
		states = append(states, s)
	}
	sort.Strings(states)
	for _, s := range states {
		fmt.Fprintf(&b, "| `%s` | %s | %g |\n", s, c.States[s], c.StateImpact[s])
	}
	outcomes := make([]string, 0, len(c.Outcomes))
	for o := range c.Outcomes {
		outcomes = append(outcomes, o)
	}
	sort.Strings(outcomes)
	for _, o := range outcomes {
		fmt.Fprintf(&b, "| outcome `%s` | %s | %g |\n", o, c.Outcomes[o].Title, c.Outcomes[o].Impact)
	}

	for _, group := range []string{GroupWayIn, GroupMovingOn, GroupOutcome} {
		fmt.Fprintf(&b, "\n## %s\n", groupTitles[group])
		for _, r := range c.Rules {
			if r.Group != group {
				continue
			}
			fmt.Fprintf(&b, "\n### %d. %s\n\n`%s` · %s", r.Number, r.Title, r.ID, r.Tactic)
			var techs []string
			for _, t := range r.Techniques {
				techs = append(techs, t.ID+" "+t.Name)
			}
			fmt.Fprintf(&b, " · %s\n\n", strings.Join(techs, "; "))
			if len(r.NeedsAll) > 0 {
				fmt.Fprintf(&b, "**Needs:** %s\n\n", "`"+strings.Join(r.NeedsAll, "` and `")+"`")
			}
			if len(r.NeedsAny) > 0 {
				fmt.Fprintf(&b, "**Needs one of:** %s\n\n", "`"+strings.Join(r.NeedsAny, "`, `")+"`")
			}
			for _, rd := range r.Reads {
				fmt.Fprintf(&b, "**Reads:** the %s lens's `%s` (%s)\n\n", rd.Lens, strings.Join(rd.Kinds, "`, `"),
					rd.Likelihood)
			}
			fmt.Fprintf(&b, "**Leads to:** `%s`\n\n**In plain language:** %s\n\n**Fix:** %s\n", r.LeadsTo, r.Plain, r.Fix)
			if len(r.Misleads) > 0 {
				b.WriteString("\n**When it can mislead:**\n\n")
				for _, m := range r.Misleads {
					fmt.Fprintf(&b, "- %s\n", m)
				}
			}
		}
	}
	return b.String()
}
