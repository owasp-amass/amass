// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// BuildEvidenceBundle numbers the stored edges behind inv's answer, in
// answer order and without repeats: witnessed paths, vendor witnesses,
// table row witnesses, and the edges a family, a corporate group or another
// lens report names (lens.Witnessed). At most max items are kept.
func BuildEvidenceBundle(inv Investigation, max int) review.EvidenceBundle {
	var edges []graph.WitnessEdge
	var subjects []string
	for _, m := range inv.Matches {
		edges = append(edges, lens.PathWitness(m)...)
		if len(m.Nodes) > 0 {
			subjects = append(subjects, graph.AssetLabel(m.Nodes[0]))
		}
	}
	if r := inv.ThirdPartyReport; r != nil {
		subjects = append(append(subjects, graph.AssetLabel(r.Root)), r.Owners...)
		edges = append(edges, vendorWitness(r.Vendors, max)...)
	}
	if r := inv.ControlledReport; r != nil {
		subjects = append(append(subjects, graph.AssetLabel(r.Root)), r.Owners...)
	}
	if r := inv.GapReport; r != nil {
		subjects = append(subjects, graph.AssetLabel(r.Root), graph.AssetLabel(r.Owner))
		for _, c := range r.Candidates {
			for _, s := range c.Signals {
				edges = append(edges, s.Witness...)
			}
		}
	}
	if r := inv.TableReport; r != nil {
		subjects = append(append(subjects, graph.AssetLabel(r.Root)), r.Owners...)
		for _, w := range r.Witness {
			edges = append(edges, w...)
		}
	}
	// a lens that names the edges its answer rests on is cited by them
	if r := inv.FamilyReport; r != nil {
		if r.Main != nil {
			subjects = append(subjects, graph.AssetLabel(*r.Main))
		}
		subjects = append(subjects, r.Domain)
		edges = append(edges, r.Witnesses()...)
	}
	if r := inv.OrgGroupReport; r != nil {
		subjects = append(subjects, r.SubjectNames()...)
		edges = append(edges, r.Witnesses()...)
	}
	if r, ok := inv.LensReport.(lens.Witnessed); ok {
		edges = append(edges, r.Witnesses()...)
		if n, ok := inv.LensReport.(interface{ SubjectNames() []string }); ok {
			subjects = append(subjects, n.SubjectNames()...)
		}
	}

	sources := map[string][]string{}
	if d := inv.EvidenceDossier; d != nil {
		for _, p := range d.Paths {
			for _, e := range p.Edges {
				sources[e.EdgeID] = e.AttributedSources
			}
		}
	}

	var b review.EvidenceBundle
	seenSubject := map[string]bool{}
	for _, s := range subjects {
		if s != "" && !seenSubject[strings.ToLower(s)] {
			seenSubject[strings.ToLower(s)] = true
			b.Subjects = append(b.Subjects, s)
		}
	}

	seen := map[string]bool{}
	for _, e := range edges {
		key := e.EdgeID
		if key == "" {
			key = e.FromID + "\x00" + e.Label + "\x00" + e.ToID
		}
		if seen[key] {
			continue
		}
		if len(b.Items) >= max {
			b.Truncated = true
			break
		}

		seen[key] = true
		b.Items = append(b.Items, review.EvidenceItem{ID: fmt.Sprintf("E%d", len(b.Items)+1), WitnessEdge: e,
			Sources: sources[e.EdgeID]})
	}

	return b
}

// citation matches one cited item.
const citation = `(?:\d+:)?E\d+`

// vendorWitness is the vendors' witness edges, each vendor's together, or,
// when they are more than max, a round of each vendor's edges at a time:
// a bundle cut at its limit then still witnesses every vendor it reaches,
// not the first vendors' every edge.
func vendorWitness(vendors []lens.VendorUse, max int) []graph.WitnessEdge {
	var all []graph.WitnessEdge
	for _, v := range vendors {
		all = append(all, v.Witness...)
	}
	if len(all) <= max {
		return all
	}

	var out []graph.WitnessEdge
	for round := 0; ; round++ {
		more := false
		for _, v := range vendors {
			if round < len(v.Witness) {
				out = append(out, v.Witness[round])
				more = true
			}
		}
		if !more {
			return out
		}
	}
}

var (
	// a citation of several investigations' evidence says whose it is by
	// place: [2:E5] (MergeBundles)
	citationGroup = regexp.MustCompile(`\[(` + citation + `(?:\s*,\s*` + citation + `)*)\]`)
	citationID    = regexp.MustCompile(citation)
	sentenceEnd   = regexp.MustCompile(`([.!?])\s+`)
	// identifiers finds hostnames and IPv4 addresses in prose.
	identifiers = regexp.MustCompile(`(?i)\b(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})\b`)
	cveID       = regexp.MustCompile(`(?i)\bcve-\d{4}-\d{4,}\b`)
	// serviceLabel is a Service's label: its host, protocol and port.
	serviceLabel = regexp.MustCompile(`^([^:/\s]+):(?:tcp|udp):\d+$`)
)

// hostOf returns the host a URL's or a Service's label names, in lower
// case, or "" for any other label.
func hostOf(label string) string {
	label = strings.ToLower(label)
	if strings.Contains(label, "://") {
		if u, err := url.Parse(label); err == nil {
			return u.Hostname()
		}
		return ""
	}
	if m := serviceLabel.FindStringSubmatch(label); m != nil {
		return m[1]
	}
	return ""
}

// mentions reports whether an item names an asset: as one of its two
// assets, or as the host of a URL or a Service among them.
func mentions(i review.EvidenceItem, label string) bool {
	for _, l := range []string{i.From, i.To} {
		if strings.EqualFold(l, label) || strings.EqualFold(hostOf(l), label) {
			return true
		}
	}
	return false
}

// bundleLabels are the names prose about a bundle may use, longest first:
// its subjects, its items' assets, and the hosts of their URLs and Services.
// Names under four characters are left out, as they match by chance.
func bundleLabels(bundle review.EvidenceBundle) []string {
	var labels []string
	seen := map[string]bool{}
	add := func(l string) {
		if key := strings.ToLower(l); len(l) >= 4 && !seen[key] {
			seen[key] = true
			labels = append(labels, l)
		}
	}
	for _, l := range bundle.Subjects {
		add(l)
	}
	for _, i := range bundle.Items {
		for _, l := range []string{i.From, i.To} {
			add(l)
			add(hostOf(l))
		}
	}
	sort.SliceStable(labels, func(i, j int) bool { return len(labels[i]) > len(labels[j]) })
	return labels
}

// MergeBundles puts several investigations' evidence in one bundle, for
// prose that cites more than one: the items of the second are numbered 2:E1
// and on.
func MergeBundles(bundles []review.EvidenceBundle) review.EvidenceBundle {
	var out review.EvidenceBundle
	for n, b := range bundles {
		for _, s := range b.Subjects {
			graph.AddUnique(&out.Subjects, s)
		}
		for _, i := range b.Items {
			i.ID = fmt.Sprintf("%d:%s", n+1, i.ID)
			out.Items = append(out.Items, i)
		}
		out.Truncated = out.Truncated || b.Truncated
	}
	return out
}

// NotChecked lists the sentences whose citations could not be checked
// against what they say: each names nothing but the question's subjects, so
// any item of the bundle would do as its citation. They are not problems,
// but whoever relies on the check should read their cited lines.
func NotChecked(text string, bundle review.EvidenceBundle) []string {
	subject := map[string]bool{}
	for _, l := range bundle.Subjects {
		subject[strings.ToLower(l)] = true
	}
	labels := bundleLabels(bundle)

	out := []string{}
	for n, s := range sentences(text) {
		plain := strings.ToLower(citationGroup.ReplaceAllString(s, ""))
		checked := cveID.MatchString(plain)
		for _, l := range labels {
			ll := strings.ToLower(l)
			if !strings.Contains(plain, ll) {
				continue
			}
			plain = strings.ReplaceAll(plain, ll, strings.Repeat("#", len(ll)))
			checked = checked || !subject[ll]
		}
		if !checked {
			out = append(out, fmt.Sprintf("sentence %d names nothing its citations could be checked against: %q",
				n+1, s))
		}
	}
	return out
}

// sentences splits prose into sentences, keeping citations that follow the
// final punctuation with their sentence ("... vendor. [E2] Next").
func sentences(text string) []string {
	text = strings.TrimSpace(strings.Join(strings.Fields(text), " "))
	text = regexp.MustCompile(`([.!?])\s*(`+citationGroup.String()+`)`).ReplaceAllString(text, " $2$1")

	var out []string
	for _, s := range sentenceEnd.Split(text, -1) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}

	return out
}

// VerifyCitations checks prose against bundle and returns every problem:
// a sentence without a citation, a citation of an unknown item, an asset of
// the bundle or a CVE named in a sentence whose citations do not include it,
// or a hostname or IP address that appears nowhere in the evidence. A host is
// included in an item naming one of its URLs or Services. The
// question's subjects may be named in any cited sentence. A sentence that
// names several assets must cite what ties each to the others (unlinked).
// Names are matched longest first, so "www.example.com" does not also count
// as "example.com".
func VerifyCitations(text string, bundle review.EvidenceBundle) []string {
	byID := map[string]review.EvidenceItem{}
	subject := map[string]bool{}
	for _, l := range bundle.Subjects {
		subject[strings.ToLower(l)] = true
	}
	for _, i := range bundle.Items {
		byID[i.ID] = i
	}
	labels := bundleLabels(bundle)

	var problems []string
	ss := sentences(text)
	if len(ss) == 0 {
		return []string{"the answer is empty"}
	}
	for n, s := range ss {
		cited := map[string]bool{}
		for _, g := range citationGroup.FindAllStringSubmatch(s, -1) {
			for _, id := range citationID.FindAllString(g[1], -1) {
				if _, ok := byID[id]; !ok {
					problems = append(problems,
						fmt.Sprintf("sentence %d cites %s, which is not in the evidence", n+1, id))
					continue
				}

				cited[id] = true
			}
		}
		if len(cited) == 0 {
			problems = append(problems, fmt.Sprintf("sentence %d has no citation: %q", n+1, s))
			continue
		}

		plain := strings.ToLower(citationGroup.ReplaceAllString(s, ""))
		for _, id := range identifiers.FindAllString(plain, -1) {
			if !inEvidence(id, labels) {
				problems = append(problems, fmt.Sprintf("sentence %d names %s, which is not in the evidence", n+1, id))
			}
		}

		for _, cve := range cveID.FindAllString(plain, -1) {
			// one that is itself an asset of the bundle is checked as such
			supported := slices.ContainsFunc(labels, func(l string) bool { return strings.EqualFold(l, cve) })
			for id := range cited {
				i := byID[id]
				supported = supported || strings.Contains(strings.ToLower(i.From+" "+i.To), cve)
			}
			if !supported {
				problems = append(problems, fmt.Sprintf("sentence %d names %s but none of its citations mention it",
					n+1, strings.ToUpper(cve)))
			}
		}

		var named []string
		for _, l := range labels {
			ll := strings.ToLower(l)
			if !strings.Contains(plain, ll) {
				continue
			}

			plain = strings.ReplaceAll(plain, ll, strings.Repeat("#", len(ll)))
			named = append(named, ll)
			if subject[ll] {
				continue
			}

			supported := false
			for id := range cited {
				if mentions(byID[id], l) {
					supported = true
					break
				}
			}
			if !supported {
				problems = append(problems, fmt.Sprintf("sentence %d names %s but none of its citations mention it",
					n+1, l))
			}
		}
		problems = append(problems, unlinked(n+1, named, subject, cited, byID)...)
	}

	return problems
}

// unlinked checks that a sentence naming several assets cites what ties
// them: each one it names, besides the question's subjects, must be joined
// by the cited items, directly or through assets the sentence leaves
// unnamed, to another asset the sentence names. A sentence that names one
// asset besides the subjects needs no tie. Names that each appear in some
// cited item do not by themselves show that the items bear out what the
// sentence says of them together.
func unlinked(n int, named []string, subject, cited map[string]bool, byID map[string]review.EvidenceItem) []string {
	// the question's subjects may be named beside one other asset: every
	// item is about them
	others := 0
	for _, l := range named {
		if !subject[l] {
			others++
		}
	}
	if others < 2 {
		return nil
	}

	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	for id := range cited {
		i := byID[id]
		for _, l := range []string{i.From, i.To} {
			if h := hostOf(l); h != "" {
				parent[find(h)] = find(strings.ToLower(l))
			}
		}
		parent[find(strings.ToLower(i.From))] = find(strings.ToLower(i.To))
	}

	var problems []string
	for _, l := range named {
		if subject[l] {
			continue
		}
		linked := false
		for _, other := range named {
			if other != l && find(other) == find(l) {
				linked = true
				break
			}
		}
		if !linked {
			problems = append(problems, fmt.Sprintf("sentence %d names %s, but no cited item ties it to "+
				"anything else the sentence names", n, l))
		}
	}
	return problems
}

// CitedItems returns the bundle items text cites, in bundle order.
func CitedItems(text string, bundle review.EvidenceBundle) []review.EvidenceItem {
	cited := map[string]bool{}
	for _, g := range citationGroup.FindAllStringSubmatch(text, -1) {
		for _, id := range citationID.FindAllString(g[1], -1) {
			cited[id] = true
		}
	}

	var out []review.EvidenceItem
	for _, i := range bundle.Items {
		if cited[i.ID] {
			out = append(out, i)
		}
	}

	return out
}

// inEvidence reports whether an identifier from prose is, or is part of, an
// evidence label (a hostname may appear inside a URL label).
func inEvidence(id string, labels []string) bool {
	for _, l := range labels {
		if strings.Contains(strings.ToLower(l), id) {
			return true
		}
	}

	return false
}
