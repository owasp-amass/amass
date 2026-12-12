// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// TextPaths is how many paths a text report lists.
const TextPaths = 10

// Ending is where a path ends, as "someone ...".
func (r Report) Ending(p Path) string {
	if o, ok := r.Outcomes[p.Ends]; ok {
		return "someone " + o.Title
	}
	return "someone " + r.States[p.Ends]
}

// Unread lists the lenses that could not be read, with why, and Partial
// those that stopped early.
func (r Report) Unread() (unread, partial []string) {
	for _, l := range r.Lenses {
		if l.Error != "" {
			unread = append(unread, l.Lens+" ("+l.Error+")")
		}
		if l.Truncated {
			partial = append(partial, l.Lens)
		}
	}
	return unread, partial
}

// FormatReport writes a plan as text: the most likely paths and the fixes
// that break the most, or one path (numbered from 1) in full.
func FormatReport(r Report, path int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Attack paths of %s: %d paths from %d findings.\n", graph.AssetLabel(r.Root), len(r.Paths),
		len(r.Findings))
	b.WriteString("A plan only: nothing was tested, probed or contacted. People are counted, never named.\n")
	unread, partial := r.Unread()
	if len(unread) > 0 {
		fmt.Fprintf(&b, "Lenses not read: %s\n", strings.Join(unread, "; "))
	}
	if len(partial) > 0 {
		fmt.Fprintf(&b, "Lenses that stopped early (their findings are partial): %s\n", strings.Join(partial, ", "))
	}

	if path > 0 {
		if path > len(r.Paths) {
			fmt.Fprintf(&b, "\nThere are %d paths; -path is 1 to %d.\n", len(r.Paths), len(r.Paths))
			return b.String()
		}
		b.WriteString("\n")
		writePath(&b, r, path-1, true)
		return b.String()
	}
	if len(r.Paths) == 0 {
		b.WriteString("\nNo attack paths: the lenses found nothing the rules chain into a step.\n")
		return b.String()
	}

	for i := range r.Paths[:min(TextPaths, len(r.Paths))] {
		b.WriteString("\n")
		writePath(&b, r, i, false)
	}
	if more := len(r.Paths) - TextPaths; more > 0 {
		fmt.Fprintf(&b, "\n%d more, less likely paths are not listed (-format json lists them all).\n", more)
	}
	if len(r.Fixes) > 0 {
		b.WriteString("\nFixes that break the most paths:\n")
		for _, f := range r.Fixes[:min(5, len(r.Fixes))] {
			fmt.Fprintf(&b, "- %s (breaks %d): %s\n", f.Title, f.Paths, f.Fix)
		}
	}
	b.WriteString("\nShow one path in full with -path <number>.\n")
	return b.String()
}

// writePath writes one path: its likelihood and summary, then each step
// with its techniques, what could happen and its fix; in full, also what
// the step rests on, its findings and when it can be wrong.
func writePath(b *strings.Builder, r Report, i int, full bool) {
	p := r.Paths[i]
	fmt.Fprintf(b, "%d. [%s] %s\n", i+1, p.Likelihood, p.Summary)
	if !p.Complete {
		fmt.Fprintf(b, "   (goes no further than: %s)\n", r.Ending(p))
	}
	for k, si := range p.Steps {
		st := r.Steps[si]
		var techs []string
		for _, t := range st.Techniques {
			techs = append(techs, t.ID+" "+t.Name)
		}
		fmt.Fprintf(b, "   %d. %s (%s) · %s\n", k+1, st.Title, st.Likelihood, strings.Join(techs, "; "))
		fmt.Fprintf(b, "      %s\n", st.Plain)
		if full {
			if len(st.Targets) > 0 {
				var names []string
				for _, t := range st.Targets {
					names = append(names, t.Where())
				}
				fmt.Fprintf(b, "      Rests on: %s", strings.Join(names, ", "))
				if st.Count > len(st.Targets) {
					fmt.Fprintf(b, " (%d in all)", st.Count)
				}
				b.WriteString("\n")
			}
			for _, d := range st.Details {
				fmt.Fprintf(b, "      Finding: %s\n", d)
			}
			for _, v := range st.Vulns {
				fmt.Fprintf(b, "      Vulnerability: %s\n", VulnLine(v))
			}
			for _, m := range st.Misleads {
				fmt.Fprintf(b, "      Can be wrong: %s\n", m)
			}
		}
		fmt.Fprintf(b, "      Fix: %s\n", st.Fix)
	}
}

// VulnLine is one vulnerability in a line: its ID, score, whether it is
// known exploited, the software and where it is, and who stored it.
func VulnLine(v Vuln) string {
	line := v.ID
	if v.Score > 0 {
		line += fmt.Sprintf(" (%.1f %s)", v.Score, v.Severity)
	}
	if v.KEV {
		line += ", known exploited"
		if v.KEVAdded != "" {
			line += " since " + v.KEVAdded
		}
	}
	if v.Software != "" {
		line += ", " + v.Software
	}
	if v.Where != "" {
		line += " on " + v.Where
	}
	if v.Stored {
		line += "; stored in the database"
		if v.StoredBy != "" {
			line += " by " + v.StoredBy
		}
	}
	if v.Description != "" {
		line += ": " + v.Description
	}
	return line
}
