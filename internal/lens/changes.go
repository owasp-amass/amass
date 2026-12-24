// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensChanges asks what changed in what a domain or organization controls
// since a time. The answer is built in Go; nothing is written.
const LensChanges = "changes"

// ChangeGroup counts changes of one kind: assets of one type, or relations
// of one purpose.
type ChangeGroup struct {
	Key      string   `json:"key"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
	// IDs are the stored assets the group counts, at most MaxGroupIDs, for
	// a reader that points at them (the explorer's charts); not written.
	IDs []string `json:"-"`
	// Own marks the subject's own group, such as the names on its networks;
	// Key then names the organization (selfName). Not written.
	Own bool `json:"-"`
}

// markOwn marks the group that is called name as the subject's own.
func markOwn(groups []ChangeGroup, name string) []ChangeGroup {
	for i := range groups {
		groups[i].Own = groups[i].Own || groups[i].Key == name
	}
	return groups
}

// MaxGroupIDs bounds the stored assets a ChangeGroup keeps.
const MaxGroupIDs = 200

// ChangesReport is the result of the changes lens.
type ChangesReport struct {
	Root      graph.Asset `json:"root"`
	Owners    []string    `json:"owners,omitempty"`
	Since     time.Time   `json:"since"`
	Footprint int         `json:"footprint"`
	// LastSeen is when the subject itself was last seen; nothing can have
	// gone quiet when no enumeration has seen it since.
	LastSeen time.Time `json:"last_seen"`
	// NewAssets are controlled assets first stored since, by type, and
	// NewRelations relations of controlled assets first stored since, by
	// purpose: new names, addresses, certificates, providers, registrants.
	NewAssets    []ChangeGroup `json:"new_assets"`
	NewRelations []ChangeGroup `json:"new_relations"`
	// QuietAssets and QuietRelations were not seen again since, though the
	// subject was: removed, moved, or no longer found.
	QuietAssets    []ChangeGroup `json:"quiet_assets"`
	QuietRelations []ChangeGroup `json:"quiet_relations"`
	// Answers are the subject's crawled pages whose answer changed since
	// then (changes_answers.go); AnswersCut reports more than were listed.
	Answers    []AnswerChange `json:"answers,omitempty"`
	AnswersCut bool           `json:"answers_cut,omitempty"`
	// Run is the latest finished collection run since then that covered the
	// subject, when one is recorded: quiet then means that run did not see
	// it.
	Run *graph.CollectionRun `json:"run,omitempty"`
	// All is every changed asset and relation the groups count, in the
	// order found, when the context asked for them (WithEveryChange). The
	// lens's own report gives the groups and a few examples of each.
	All       []Change `json:"-"`
	Reads     int      `json:"reads"`
	Truncated bool     `json:"truncated"`
	Reason    string   `json:"reason,omitempty"`
}

// The kinds of change a report groups.
const (
	ChangeNewAssets      = "new_assets"
	ChangeNewRelations   = "new_relations"
	ChangeQuietAssets    = "quiet_assets"
	ChangeQuietRelations = "quiet_relations"
)

// Change is one changed asset or relation.
type Change struct {
	// Kind is one of the kinds of change, and Key the group it is counted
	// in: the asset's type, or what the relation is for.
	Kind string
	Key  string
	// Asset is the asset, or the relation's source; To and Label are the
	// relation's target and label.
	Asset graph.Asset
	To    graph.Asset
	Label string
	// FirstStored and LastSeen are the asset's or the relation's.
	FirstStored time.Time
	LastSeen    time.Time
}

type everyChangeKey struct{}

// WithEveryChange returns ctx asking the changes lens to keep every change
// it counts (ChangesReport.All), as a feed of changes needs, and not only
// the examples its report shows.
func WithEveryChange(ctx context.Context) context.Context {
	return context.WithValue(ctx, everyChangeKey{}, true)
}

var changesJSON = semantics.File("changes.json")

type changesRules struct {
	License           string `json:"_license"`
	About             string `json:"_about"`
	DefaultWindowDays int    `json:"default_window_days"`
	Examples          int    `json:"examples"`
}

var loadChangesRules = sync.OnceValue(func() changesRules {
	var r changesRules
	if err := graph.DecodeStrict(changesJSON, &r); err != nil {
		panic("changes.json: " + err.Error())
	}
	if r.DefaultWindowDays < 1 || r.Examples < 1 {
		panic("changes.json: default_window_days and examples must be positive")
	}

	return r
})

// changesNow is the clock the default window ends at; tests replace it.
var changesNow = time.Now

// DefaultChangesSince is the start of the window a question without a time
// covers.
func DefaultChangesSince() time.Time {
	return changesNow().AddDate(0, 0, -loadChangesRules().DefaultWindowDays)
}

// FindChanges walks the controlled footprint of a domain or organization, as
// the vendors lens does, and compares it with since using the times each
// asset and relation was first stored and last seen: what appeared since,
// and what was not seen again since though the subject was. A zero since
// means the default window. It reads only.
func FindChanges(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, since time.Time,
	limits LensLimits) (ChangesReport, error) {
	if since.IsZero() {
		since = DefaultChangesSince()
	}
	out := ChangesReport{Root: root, Since: since, LastSeen: root.LastSeen}
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return out, errors.New("the changes lens requires relationship semantics")
	}
	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return out, errors.New("bounded graph reader required")
	}
	if err := limits.Validate(); err != nil {
		return out, err
	}

	report := ThirdPartyReport{Root: root, FootprintTypes: map[string]int{}}
	w := newLensWalker(ctx, g, bounded, meaning, schema.Relations(), root, &report)
	w.limit(limits)
	roots := []graph.Asset{root}
	owners, err := w.footprintOwners(root)
	if err != nil {
		return out, err
	}
	for _, o := range owners {
		out.Owners = append(out.Owners, graph.AssetLabel(o))
		roots = append(roots, o)
		if o.LastSeen.After(out.LastSeen) {
			out.LastSeen = o.LastSeen
		}
	}

	owned, order, err := w.controlledFootprint(roots)
	if err != nil {
		return out, err
	}
	out.Footprint = len(owned)

	// Something is quiet only if the subject was seen after since and the
	// thing was not; a day's margin keeps one enumeration's own spread of
	// times from counting. A recorded run that covered the subject makes it
	// exact: what it did not see is quiet.
	quietBefore := since
	seenSince := out.LastSeen.After(since.Add(24 * time.Hour))
	run, err := coveringRun(ctx, g, roots, since)
	if err != nil {
		return out, err
	}
	if run != nil {
		out.Run = run
		quietBefore, seenSince = run.StartedAt, true
	}

	c := changeTally{examples: loadChangesRules().Examples, groups: map[string]map[string]*ChangeGroup{}}
	every, _ := ctx.Value(everyChangeKey{}).(bool)
	keep := func(kind, key string, a, to graph.Asset, label string, first, last time.Time) {
		if every {
			out.All = append(out.All, Change{Kind: kind, Key: key, Asset: a, To: to, Label: label,
				FirstStored: first, LastSeen: last})
		}
	}
	for _, id := range order {
		a := owned[id]
		label := graph.AssetLabel(a)
		if a.CreatedAt.After(since) {
			c.addAsset(ChangeNewAssets, a.Type, label, a.ID)
			keep(ChangeNewAssets, a.Type, a, graph.Asset{}, "", a.CreatedAt, a.LastSeen)
		} else if seenSince && !a.LastSeen.IsZero() && a.LastSeen.Before(quietBefore) {
			c.addAsset(ChangeQuietAssets, a.Type, label, a.ID)
			keep(ChangeQuietAssets, a.Type, a, graph.Asset{}, "", a.CreatedAt, a.LastSeen)
		}
	}

	seenEdge := map[string]bool{}
	for _, id := range order {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			break
		}

		a := owned[id]
		steps, err := w.steps(a)
		if err != nil {
			return out, err
		}
		for _, s := range steps {
			if seenEdge[s.edge.ID] {
				continue
			}
			seenEdge[s.edge.ID] = true

			from, to := a, s.other
			if !s.forward {
				from, to = s.other, a
			}
			key := s.purpose
			if key == "" {
				key = s.edge.Label
			}
			example := fmt.Sprintf("%s --%s--> %s", graph.AssetLabel(from), s.edge.Label, graph.AssetLabel(to))
			switch {
			case s.edge.CreatedAt.After(since):
				c.add(ChangeNewRelations, key, example)
				keep(ChangeNewRelations, key, from, to, s.edge.Label, s.edge.CreatedAt, s.edge.LastSeen)
			case seenSince && !s.edge.LastSeen.IsZero() && s.edge.LastSeen.Before(quietBefore):
				c.add(ChangeQuietRelations, key, example)
				keep(ChangeQuietRelations, key, from, to, s.edge.Label, s.edge.CreatedAt, s.edge.LastSeen)
			}
		}
	}

	out.Answers, out.AnswersCut = answerChanges(ctx, g, owned, order, since)
	out.NewAssets, out.QuietAssets = c.list(ChangeNewAssets), c.list(ChangeQuietAssets)
	out.NewRelations, out.QuietRelations = c.list(ChangeNewRelations), c.list(ChangeQuietRelations)
	out.Reads = report.Reads
	out.Truncated, out.Reason = report.Truncated, report.Reason
	return out, nil
}

type changeTally struct {
	examples int
	groups   map[string]map[string]*ChangeGroup
}

func (c *changeTally) add(kind, key, example string) {
	if c.groups[kind] == nil {
		c.groups[kind] = map[string]*ChangeGroup{}
	}
	g, ok := c.groups[kind][key]
	if !ok {
		g = &ChangeGroup{Key: key}
		c.groups[kind][key] = g
	}
	g.Count++
	if len(g.Examples) < c.examples {
		graph.AddUnique(&g.Examples, example)
	}
}

// addAsset is add for a stored asset, whose ID the group keeps.
func (c *changeTally) addAsset(kind, key, example, id string) {
	c.add(kind, key, example)
	if g := c.groups[kind][key]; len(g.IDs) < MaxGroupIDs {
		graph.AddUnique(&g.IDs, id)
	}
}

func (c *changeTally) list(kind string) []ChangeGroup {
	var out []ChangeGroup
	for _, g := range c.groups[kind] {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// coveringRun returns the latest finished collection run started after since
// whose scope covers one of roots: names it, or names a domain one of them
// is a name under. It returns nil when none is recorded or the graph does
// not record runs.
func coveringRun(ctx context.Context, g graph.Graph, roots []graph.Asset, since time.Time) (*graph.CollectionRun, error) {
	rr, ok := g.(graph.RunReader)
	if !ok {
		return nil, nil
	}

	runs, err := rr.CollectionRuns(ctx, since, changesRunsRead)
	if errors.Is(err, graph.ErrUnsupported) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	for _, run := range runs {
		if run.Status != graph.RunFinished || !run.StartedAt.After(since) {
			continue
		}
		for _, t := range run.Scope {
			for _, r := range roots {
				if runCovers(t, r) {
					found := run
					return &found, nil
				}
			}
		}
	}

	return nil, nil
}

// changesRunsRead bounds the runs the changes lens reads.
const changesRunsRead = 200

func runCovers(t graph.RunTarget, a graph.Asset) bool {
	if strings.EqualFold(t.Type, a.Type) && strings.EqualFold(strings.TrimSuffix(t.Key,
		"."), strings.TrimSuffix(a.Key, ".")) {
		return true
	}
	if t.Type != "FQDN" || a.Type != "FQDN" {
		return false
	}

	name := strings.ToLower(strings.TrimSuffix(graph.FQDNName(a), "."))
	domain := strings.ToLower(strings.TrimSuffix(t.Key, "."))
	return domain != "" && strings.HasSuffix(name, "."+domain)
}

// writeAnswerChanges writes the crawled pages whose answer changed.
func writeAnswerChanges(b *strings.Builder, changes []AnswerChange, cut bool) {
	if len(changes) == 0 {
		return
	}
	b.WriteString("\nCrawled pages that answer differently now, newest first:\n")
	for _, c := range changes {
		var parts []string
		if c.Status != "" {
			parts = append(parts, "status "+c.Status)
		}
		if len(c.Lost) > 0 {
			parts = append(parts, "lost "+strings.Join(c.Lost, ", "))
		}
		if len(c.Gained) > 0 {
			parts = append(parts, "gained "+strings.Join(c.Gained, ", "))
		}
		if c.SoftwareBefore != nil || c.SoftwareAfter != nil {
			parts = append(parts, "software "+listOrNone(c.SoftwareBefore)+" -> "+listOrNone(c.SoftwareAfter))
		}
		fmt.Fprintf(b, "  %s %s: %s\n", c.At.Format("2006-01-02"), c.URL, strings.Join(parts, "; "))
	}
	if cut {
		fmt.Fprintf(b, "  (the newest %d are listed)\n", len(changes))
	}
}

// listOrNone joins a list, or says none.
func listOrNone(list []string) string {
	if len(list) == 0 {
		return "none named"
	}
	return strings.Join(list, ", ")
}

// FormatChangesReport renders the changes lens for a terminal.
func FormatChangesReport(r ChangesReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "What changed in %s since %s", graph.AssetLabel(r.Root), r.Since.Format("2006-01-02"))
	if len(r.Owners) > 0 {
		fmt.Fprintf(&b, ", with all that belongs to %s", strings.Join(r.Owners, " and "))
	}
	fmt.Fprintf(&b, ". Assets compared: %d (%d reads).\n", r.Footprint, r.Reads)

	write := func(title string, groups []ChangeGroup) {
		if len(groups) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n", title)
		for _, g := range groups {
			fmt.Fprintf(&b, "  %s: %d, such as %s\n", g.Key, g.Count, strings.Join(g.Examples, "; "))
		}
	}
	write("New assets, by type", r.NewAssets)
	write("New relations, by what they are for", r.NewRelations)
	if r.Run != nil {
		fmt.Fprintf(&b, "\nCompared with the latest enumeration of it, which %s started %s", r.Run.Tool,
			r.Run.StartedAt.Format("2006-01-02 15:04"))
		if r.Run.ExternalID != "" {
			fmt.Fprintf(&b, " (%s)", r.Run.ExternalID)
		}

		b.WriteString(".\n")
		write("Assets it did not see again, by type", r.QuietAssets)
		write("Relations it did not see again, by what they are for", r.QuietRelations)
	} else if r.LastSeen.After(r.Since.Add(24 * time.Hour)) {
		write("Assets not seen again since then, by type", r.QuietAssets)
		write("Relations not seen again since then, by what they are for", r.QuietRelations)
	} else {
		fmt.Fprintf(&b, "\nIt has not been enumerated since %s, so what is gone cannot be told.\n",
			r.Since.Format("2006-01-02"))
	}
	writeAnswerChanges(&b, r.Answers, r.AnswersCut)
	if len(r.NewAssets)+len(r.NewRelations)+len(r.QuietAssets)+len(r.QuietRelations)+len(r.Answers) == 0 {
		b.WriteString("Nothing changed.\n")
	}

	b.WriteString("New means first stored since then. What was not seen again may still be there: " +
		"it is not proven removed.")
	if r.Truncated {
		fmt.Fprintf(&b, " Results are partial (%s)%s", r.Reason, partialAdvice(r.Reason))
	}
	b.WriteString("\n")
	return b.String()
}
