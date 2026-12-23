// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensReport assembles an attack surface report from the other lenses.
const LensReport = "report"

var reportLens = SubjectLens{
	Name:        LensReport,
	Command:     "report",
	Description: "An attack surface report: key findings first (takeovers, exposure, old software, expiries, spoofing), then each lens",
	Examples: []string{
		"Write an attack surface report for <domain>",
		"Summarize the security posture of <organization>",
	},
}

// The report runs the other registered lenses, so its Find is set once the
// registry exists.
func init() {
	reportLens.Find = func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindReport(ctx, g, schema, root, opts.Limits)
	}
}

var reportJSON = semantics.File("report.json")

type reportSectionRule struct {
	Lens  string `json:"lens"`
	Title string `json:"title"`
}

type reportFindingRule struct {
	Lens     string `json:"lens"`
	Kind     string `json:"kind"`
	AnyWord  bool   `json:"any_word,omitempty"`
	Title    string `json:"title"`
	Priority int    `json:"priority"`
}

type reportRules struct {
	License  string              `json:"_license"`
	About    string              `json:"_about"`
	Examples int                 `json:"examples_per_finding"`
	Sections []reportSectionRule `json:"sections"`
	Findings []reportFindingRule `json:"findings"`
}

var loadReportRules = sync.OnceValue(func() reportRules {
	var r reportRules
	if err := graph.DecodeStrict(reportJSON, &r); err != nil {
		panic("report.json: " + err.Error())
	}
	if r.Examples < 1 || len(r.Sections) == 0 {
		panic("report.json: examples_per_finding and sections are required")
	}

	return r
})

// sectionFinder runs one lens for the report.
type sectionFinder func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (Report, error)

// reportSection finds the registered subject lens a section names.
func reportSection(name string) (sectionFinder, bool) {
	if l, ok := SubjectLensNamed(name); ok && !l.NeedsOther && l.Name != LensReport {
		return func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
			limits LensLimits) (Report, error) {
			return l.Find(ctx, g, schema, root, Options{Limits: limits})
		}, true
	}

	return nil, false
}

// ReportSection is one lens's part of the report.
type ReportSection struct {
	Lens    string `json:"lens"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	Partial string `json:"partial,omitempty"`
	Error   string `json:"error,omitempty"`
}

// KeyFinding is a kind of finding worth attention, with examples.
type KeyFinding struct {
	Lens     string   `json:"lens"`
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Priority int      `json:"priority"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// SurfaceReport is the result of the report lens.
type SurfaceReport struct {
	Root     graph.Asset     `json:"root"`
	Date     time.Time       `json:"date"`
	Findings []KeyFinding    `json:"findings"`
	Sections []ReportSection `json:"sections"`
	// subjects and witness are the names the sections are about and the
	// edges they rest on, reportWitnesses of each at most.
	subjects []string
	witness  []graph.WitnessEdge
}

// reportWitnesses is how many edges the report cites of one section, so the
// first sections do not fill an answer's evidence.
const reportWitnesses = 40

// Witnesses implements Witnessed.
func (r SurfaceReport) Witnesses() []graph.WitnessEdge { return r.witness }

// SubjectNames are the names the report is about, which an answer may name
// without citing an edge.
func (r SurfaceReport) SubjectNames() []string { return r.subjects }

// reportNow is the date a report carries.
var reportNow = time.Now

// FindReport runs the report's lenses over one read of the subject's
// footprint and collects their key findings. A lens that fails is noted in
// its section; the others still run. It reads only.
func FindReport(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (SurfaceReport, error) {
	rules := loadReportRules()
	g = graph.Cached(g)
	out := SurfaceReport{Root: root, Date: reportNow(), subjects: []string{graph.AssetLabel(root)}}
	found := map[[2]string]*KeyFinding{}

	for _, sec := range rules.Sections {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		find, ok := reportSection(sec.Lens)
		if !ok {
			return out, fmt.Errorf("report.json names an unknown lens %q", sec.Lens)
		}

		part := ReportSection{Lens: sec.Lens, Title: sec.Title}
		r, err := find(ctx, g, schema, root, limits)
		if err != nil {
			part.Error = err.Error()
			out.Sections = append(out.Sections, part)
			continue
		}

		part.Text = strings.TrimSpace(r.Text())
		if partial, why := r.Partial(); partial {
			part.Partial = why
		}

		out.Sections = append(out.Sections, part)
		if w, ok := r.(Witnessed); ok {
			edges := w.Witnesses()
			out.witness = append(out.witness, edges[:min(len(edges), reportWitnesses)]...)
		}
		if n, ok := r.(interface{ SubjectNames() []string }); ok {
			for _, name := range n.SubjectNames() {
				graph.AddUnique(&out.subjects, name)
			}
		}

		for _, fact := range r.Facts() {
			words := strings.Fields(fact)
			if len(words) == 0 {
				continue
			}
			for _, fr := range rules.Findings {
				if fr.Lens != sec.Lens || (words[0] != fr.Kind && (!fr.AnyWord || !slices.Contains(words, fr.Kind))) {
					continue
				}

				key := [2]string{fr.Lens, fr.Kind}
				kf := found[key]
				if kf == nil {
					kf = &KeyFinding{Lens: fr.Lens, Kind: fr.Kind, Title: fr.Title, Priority: fr.Priority}
					found[key] = kf
				}

				kf.Count++
				example := strings.TrimSpace(strings.TrimPrefix(fact, fr.Kind))
				if fr.AnyWord {
					example = fact
				}
				if len(kf.Examples) < rules.Examples && example != "" {
					graph.AddUnique(&kf.Examples, example)
				}

				break
			}
		}
		if c, ok := r.(FactCounter); ok {
			for kind, n := range c.FactCounts() {
				if kf := found[[2]string{sec.Lens, kind}]; kf != nil {
					kf.Count = n
				}
			}
		}
	}

	for _, kf := range found {
		out.Findings = append(out.Findings, *kf)
	}

	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}

		return a.Title < b.Title
	})
	return out, nil
}

// writeFindings writes the report's heading and key findings.
func (r SurfaceReport) writeFindings(b *strings.Builder) {
	fmt.Fprintf(b, "# Attack surface report: %s\n\n", graph.AssetLabel(r.Root))
	fmt.Fprintf(b, "_Computed %s from the Amass Asset Database: what past enumerations stored, not a live "+
		"scan._\n\n", r.Date.Format("2006-01-02"))

	b.WriteString("## Key findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("Nothing stored falls in a key finding category.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(b, "- **%s** (%d)", f.Title, f.Count)
		if len(f.Examples) > 0 {
			fmt.Fprintf(b, ": %s", strings.Join(f.Examples, "; "))
			if f.Count > len(f.Examples) {
				b.WriteString("; ...")
			}
		}

		b.WriteString("\n")
	}
}

// Brief implements Briefer: the key findings, and each section's title with
// the lens that gives it.
func (r SurfaceReport) Brief() string {
	var b strings.Builder
	r.writeFindings(&b)
	b.WriteString("\n## Sections\n\n")
	for _, s := range r.Sections {
		name := s.Lens
		if l, ok := SubjectLensNamed(name); ok {
			name = l.Name
		}
		fmt.Fprintf(&b, "- %s (%s)", s.Title, name)
		switch {
		case s.Error != "":
			b.WriteString(": could not be computed: " + s.Error)
		case s.Partial != "":
			b.WriteString(": partial: " + s.Partial)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Text implements Report: the report in Markdown.
func (r SurfaceReport) Text() string {
	var b strings.Builder
	r.writeFindings(&b)

	var partial []string
	for _, s := range r.Sections {
		fmt.Fprintf(&b, "\n## %s\n\n", s.Title)
		switch {
		case s.Error != "":
			fmt.Fprintf(&b, "This section could not be computed: %s\n", s.Error)
		default:
			b.WriteString("```text\n" + s.Text + "\n```\n")
		}
		if s.Partial != "" {
			partial = append(partial, s.Title)
		}
	}
	if len(partial) > 0 {
		fmt.Fprintf(&b, "\n_Partial sections (a read limit was reached): %s. Raise the limits to cover more._\n",
			strings.Join(partial, ", "))
	}

	return b.String()
}

// Facts implements Report.
func (r SurfaceReport) Facts() []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, fmt.Sprintf("%s %s %d", f.Lens, f.Kind, f.Count))
	}

	return out
}

// Partial implements Report.
func (r SurfaceReport) Partial() (bool, string) {
	for _, s := range r.Sections {
		if s.Partial != "" {
			return true, s.Partial
		}
	}

	return false, ""
}
