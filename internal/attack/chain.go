// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Target is an asset a finding names. ID is the stored asset's, when known.
// Via are the assets it is reached through, nearest the step first: for
// vulnerable software, the host and the service it runs on.
type Target struct {
	Type string   `json:"type,omitempty"`
	Name string   `json:"name"`
	ID   string   `json:"id,omitempty"`
	Via  []Target `json:"via,omitempty"`
}

// Where names a target with the asset it is reached through last, such as
// "nginx 1.18.0 on www.acme.example:443".
func (t Target) Where() string {
	if len(t.Via) == 0 {
		return t.Name
	}
	return t.Name + " on " + t.Via[len(t.Via)-1].Name
}

// path is the IDs of the stored assets that lead to the target and its own,
// without those not known.
func (t Target) path() []string {
	var out []string
	for _, v := range append(slices.Clone(t.Via), t) {
		if v.ID != "" && !slices.Contains(out, v.ID) {
			out = append(out, v.ID)
		}
	}
	return out
}

// Vuln is one vulnerability a finding rests on: matched from the local data
// against an identified version, or stored in the database (Stored) by
// another tool or a contribution.
type Vuln struct {
	ID          string  `json:"id"`
	Score       float64 `json:"score,omitempty"`
	Severity    string  `json:"severity,omitempty"`
	KEV         bool    `json:"kev,omitempty"`
	KEVAdded    string  `json:"kev_added,omitempty"`
	Software    string  `json:"software,omitempty"`
	Where       string  `json:"where,omitempty"`
	Stored      bool    `json:"stored,omitempty"`
	StoredBy    string  `json:"stored_by,omitempty"`
	Description string  `json:"description,omitempty"`
	Reference   string  `json:"reference,omitempty"`
}

// Finding is one finding of a lens, as the rules read it. Count is how many
// it stands for, when more than its targets (a lens shows a few examples of
// many).
type Finding struct {
	Lens    string   `json:"lens"`
	Kind    string   `json:"kind"`
	Targets []Target `json:"targets,omitempty"`
	Count   int      `json:"count,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	Vulns   []Vuln   `json:"vulns,omitempty"`
}

// Step is a rule applied to the findings it reads: one step however many
// findings it gathers, so the paths stay few.
type Step struct {
	Rule       string      `json:"rule"`
	Number     int         `json:"number"`
	Title      string      `json:"title"`
	Group      string      `json:"group"`
	Tactic     string      `json:"tactic"`
	Techniques []Technique `json:"techniques"`
	Likelihood string      `json:"likelihood"`
	LeadsTo    string      `json:"leads_to"`
	Plain      string      `json:"plain"`
	Fix        string      `json:"fix"`
	Misleads   []string    `json:"misleads,omitempty"`
	// Kinds are the finding kinds it read, Targets the assets they name
	// (at most maxStepTargets) and Count how many in all.
	Kinds   []string `json:"kinds,omitempty"`
	Targets []Target `json:"targets"`
	Count   int      `json:"count"`
	Details []string `json:"details,omitempty"`
	// Vulns are the vulnerabilities its findings rest on, known exploited
	// first, then by score (at most maxStepVulns).
	Vulns []Vuln `json:"vulns,omitempty"`
}

// Path is a chain of steps (indexes into Report.Steps) from a way in to an
// outcome, or to the furthest state its steps reach. Likelihood is its
// weakest step's.
type Path struct {
	ID         string  `json:"id"`
	Steps      []int   `json:"steps"`
	Outcome    string  `json:"outcome"`
	Ends       string  `json:"ends"`
	Complete   bool    `json:"complete"`
	Likelihood string  `json:"likelihood"`
	Impact     float64 `json:"impact"`
	Summary    string  `json:"summary"`
}

// Fix is what removes a step, and how many paths removing it breaks.
type Fix struct {
	Step       int    `json:"step"`
	Rule       string `json:"rule"`
	Title      string `json:"title"`
	Fix        string `json:"fix"`
	Paths      int    `json:"paths"`
	Likelihood string `json:"likelihood"`
}

// Bounds of a plan.
const (
	maxStepTargets = 20
	maxStepVulns   = 200
	maxPathSteps   = 5
	MaxPaths       = 50
)

// Chain builds the steps the findings support and the paths they make,
// ranked by likelihood, then impact, then length.
func Chain(c Catalog, findings []Finding) ([]Step, []Path, []Fix) {
	steps := buildSteps(c, findings)
	paths := buildPaths(c, steps)
	return steps, paths, fixes(steps, paths)
}

// buildSteps applies each rule that reads findings to those it reads, and
// keeps each joining rule (no reads) as a step for the paths to use.
func buildSteps(c Catalog, findings []Finding) []Step {
	var out []Step
	for _, r := range c.Rules {
		st := Step{Rule: r.ID, Number: r.Number, Title: r.Title, Group: r.Group, Tactic: r.Tactic,
			Techniques: r.Techniques, LeadsTo: r.LeadsTo, Fix: r.Fix, Misleads: r.Misleads, Targets: []Target{}}
		if len(r.Reads) == 0 {
			st.Likelihood = High
			st.Plain = r.Plain
			out = append(out, st)
			continue
		}
		best := 0
		for _, f := range findings {
			level := readLevel(r, f)
			if level == 0 {
				continue
			}
			best = max(best, level)
			if !slices.Contains(st.Kinds, f.Kind) {
				st.Kinds = append(st.Kinds, f.Kind)
			}
			for _, t := range f.Targets {
				if len(st.Targets) < maxStepTargets && !slices.ContainsFunc(st.Targets, func(x Target) bool {
					return x.Where() == t.Where() && x.Type == t.Type
				}) {
					st.Targets = append(st.Targets, t)
				}
			}
			st.Count += max(f.Count, len(f.Targets))
			if f.Detail != "" && len(st.Details) < maxStepTargets {
				st.Details = append(st.Details, f.Detail)
			}
			for _, v := range f.Vulns {
				if len(st.Vulns) < maxStepVulns && !slices.ContainsFunc(st.Vulns, func(x Vuln) bool {
					return x.ID == v.ID && x.Software == v.Software && x.Where == v.Where && x.Stored == v.Stored
				}) {
					st.Vulns = append(st.Vulns, v)
				}
			}
		}
		sort.SliceStable(st.Vulns, func(i, j int) bool {
			a, b := st.Vulns[i], st.Vulns[j]
			if a.KEV != b.KEV {
				return a.KEV
			}
			return a.Score > b.Score
		})
		if best == 0 {
			continue
		}
		st.Likelihood = levelName(best)
		st.Plain = strings.ReplaceAll(r.Plain, "{examples}", examples(st))
		out = append(out, st)
	}
	return out
}

// readLevel is how likely a finding makes a rule's step, or 0 when the rule
// does not read it.
func readLevel(r Rule, f Finding) int {
	level := 0
	for _, rd := range r.Reads {
		if rd.Lens == f.Lens && slices.Contains(rd.Kinds, f.Kind) {
			level = max(level, likelihoodRank[rd.Likelihood])
		}
	}
	return level
}

func levelName(level int) string {
	for name, l := range likelihoodRank {
		if l == level {
			return name
		}
	}
	return Low
}

// examples names what a step's findings name: a few targets and how many
// more, or only how many when they name none (people are counted, never
// named).
func examples(st Step) string {
	if len(st.Targets) == 0 {
		if st.Rule == "phishing-the-people" || st.Kinds != nil &&
			(slices.Contains(st.Kinds, kindPeople) || slices.Contains(st.Kinds, kindMailboxes)) {
			return plural(st.Count, "person or mailbox", "people and mailboxes")
		}
		return plural(st.Count, "finding", "findings")
	}
	var names []string
	for _, t := range st.Targets[:min(3, len(st.Targets))] {
		names = append(names, t.Where())
	}
	text := strings.Join(names, ", ")
	if more := st.Count - len(names); more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// partial is a path being built: its steps, the states they reach, and its
// weakest likelihood.
type partial struct {
	steps  []int
	states map[string]bool
	level  int
}

func (p partial) with(i int, st Step) partial {
	q := partial{steps: append(slices.Clone(p.steps), i), states: map[string]bool{}, level: p.level}
	for s := range p.states {
		q.states[s] = true
	}
	q.states[st.LeadsTo] = true
	if q.level == 0 {
		q.level = likelihoodRank[st.Likelihood]
	} else {
		q.level = min(q.level, likelihoodRank[st.Likelihood])
	}
	return q
}

// buildPaths chains the steps: each way in starts a path, a step joins a
// path whose states meet its needs (a joining step may bring in the best
// way in to the one state it lacks), and a path is kept when it reaches an
// outcome. A way in that reaches none is kept on its own, as far as it goes.
func buildPaths(c Catalog, steps []Step) []Path {
	rules := map[string]Rule{}
	for _, r := range c.Rules {
		rules[r.ID] = r
	}
	isOutcome := func(st Step) bool { _, ok := c.Outcomes[st.LeadsTo]; return ok }
	// bestWay is the most likely way in to each state
	bestWay := map[string]int{}
	for i, st := range steps {
		if st.Group != GroupWayIn {
			continue
		}
		if j, ok := bestWay[st.LeadsTo]; !ok || likelihoodRank[st.Likelihood] > likelihoodRank[steps[j].Likelihood] {
			bestWay[st.LeadsTo] = i
		}
	}

	found := map[string]partial{}
	used := map[int]bool{}
	keep := func(p partial) {
		key := pathKey(p.steps)
		if _, ok := found[key]; !ok {
			found[key] = p
		}
		for _, i := range p.steps {
			used[i] = true
		}
	}

	var grow func(p partial)
	grow = func(p partial) {
		if len(p.steps) >= maxPathSteps {
			return
		}
		for i, st := range steps {
			if st.Group == GroupWayIn || slices.Contains(p.steps, i) {
				continue
			}
			r := rules[st.Rule]
			if len(r.NeedsAll)+len(r.NeedsAny) == 0 {
				continue // a step that needs nothing stands on its own
			}
			next := p
			missing := missingAll(r, p.states)
			switch {
			case len(missing) == 1 && len(r.Reads) == 0:
				j, ok := bestWay[missing[0]]
				if !ok || slices.Contains(p.steps, j) {
					continue
				}
				next = next.with(j, steps[j])
			case len(missing) > 0:
				continue
			}
			if len(r.NeedsAny) > 0 && !slices.ContainsFunc(r.NeedsAny, func(s string) bool { return next.states[s] }) {
				continue
			}
			if next.states[st.LeadsTo] && !isOutcome(st) {
				continue // it leads nowhere new
			}
			next = next.with(i, st)
			if isOutcome(st) {
				keep(next)
				continue
			}
			grow(next)
		}
	}

	for i, st := range steps {
		switch {
		case st.Group == GroupWayIn:
			grow(partial{}.with(i, st))
		case len(rules[st.Rule].NeedsAll)+len(rules[st.Rule].NeedsAny) == 0 && isOutcome(st):
			keep(partial{}.with(i, st))
		}
	}
	// a way in no complete path uses is still worth knowing
	for i, st := range steps {
		if st.Group == GroupWayIn && !used[i] {
			p := partial{}.with(i, st)
			found[pathKey(p.steps)] = p
		}
	}

	var out []Path
	for _, p := range found {
		last := steps[p.steps[len(p.steps)-1]]
		path := Path{Steps: p.steps, Ends: last.LeadsTo, Likelihood: levelName(p.level)}
		if o, ok := c.Outcomes[last.LeadsTo]; ok {
			path.Outcome, path.Complete, path.Impact = last.LeadsTo, true, o.Impact
		} else {
			path.Impact = c.StateImpact[last.LeadsTo]
		}
		path.Summary = summary(c, steps, path)
		out = append(out, path)
	}
	sort.Slice(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if likelihoodRank[x.Likelihood] != likelihoodRank[y.Likelihood] {
			return likelihoodRank[x.Likelihood] > likelihoodRank[y.Likelihood]
		}
		if x.Impact != y.Impact {
			return x.Impact > y.Impact
		}
		if len(x.Steps) != len(y.Steps) {
			return len(x.Steps) < len(y.Steps)
		}
		return x.Summary < y.Summary
	})
	if len(out) > MaxPaths {
		out = out[:MaxPaths]
	}
	for i := range out {
		out[i].ID = "path-" + strconv.Itoa(i+1)
	}
	return out
}

// missingAll lists the states a rule needs that a path lacks.
func missingAll(r Rule, states map[string]bool) []string {
	var out []string
	for _, s := range r.NeedsAll {
		if !states[s] {
			out = append(out, s)
		}
	}
	return out
}

func pathKey(steps []int) string {
	s := slices.Clone(steps)
	slices.Sort(s)
	return fmt.Sprint(s)
}

// summary is a path in one line: its steps' titles, and where it ends.
func summary(c Catalog, steps []Step, p Path) string {
	var titles []string
	for _, i := range p.Steps {
		titles = append(titles, steps[i].Title)
	}
	end := c.States[p.Ends]
	if o, ok := c.Outcomes[p.Ends]; ok {
		end = o.Title
	}
	return strings.Join(titles, " → ") + ": someone " + end
}

// fixes lists what removes each step on a path, with how many paths
// removing it breaks, the most first.
func fixes(steps []Step, paths []Path) []Fix {
	count := map[int]int{}
	best := map[int]int{}
	for _, p := range paths {
		for _, i := range p.Steps {
			count[i]++
			best[i] = max(best[i], likelihoodRank[p.Likelihood])
		}
	}
	var out []Fix
	for i, n := range count {
		out = append(out, Fix{Step: i, Rule: steps[i].Rule, Title: steps[i].Title, Fix: steps[i].Fix, Paths: n,
			Likelihood: levelName(best[i])})
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Paths != out[b].Paths {
			return out[a].Paths > out[b].Paths
		}
		if likelihoodRank[out[a].Likelihood] != likelihoodRank[out[b].Likelihood] {
			return likelihoodRank[out[a].Likelihood] > likelihoodRank[out[b].Likelihood]
		}
		return out[a].Step < out[b].Step
	})
	return out
}
