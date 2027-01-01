// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// Report is the result of a registered subject lens.
type Report interface {
	// Text renders the report for a terminal.
	Text() string
	// Facts are short lines naming what the report found, for evaluations
	// to match answers against.
	Facts() []string
	// Partial reports whether a limit cut the report short, and which.
	Partial() (bool, string)
}

// Options are what a subject lens may be given besides its subject.
type Options struct {
	Limits LensLimits
	// Since starts the window of lenses that compare with an earlier time;
	// zero means their default.
	Since time.Time
	// Other is the second subject of a lens that compares two.
	Other graph.Asset
}

// SubjectLens is a lens answered from a domain or organization alone.
// Registering one in SubjectLenses makes it an amass lens command and,
// unless it needs a second subject, an answer kind for questions.
type SubjectLens struct {
	// Name is the answer kind; Command the amass lens command.
	Name    string
	Command string
	// Description and Examples tell the question planner when to choose it.
	// They are kept short: every planner prompt carries them.
	Description string
	Examples    []string
	// NeedsOther marks a lens that compares the subject with a second one,
	// which only amass lens can name.
	NeedsOther bool
	Find       func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error)
}

// SubjectLenses lists the registered subject lenses.
func SubjectLenses() []SubjectLens {
	return []SubjectLens{
		subdomainsLens,
		servicesLens,
		networkLens,
		cloudLens,
		webLens,
		documentsLens,
		danglingLens,
		changesLens,
		vulnerableLens,
		lookalikesLens,
		certificatesLens,
		domainsLens,
		emailLens,
		disclosureLens,
		headersLens,
		exposureLens,
		concentrationLens,
		coverageLens,
		geographyLens,
		identifiersLens,
		appsLens,
		accountsLens,
		fundingLens,
		groupFundingLens,
		mergersLens,
		contactsLens,
		affiliationLens,
		compareLens,
		reportLens,
	}
}

// SubjectLensNamed returns the registered lens with an answer kind or
// command name. It reads through a cached graph, which answers what a lens
// asks twice from memory and reads ahead of it.
func SubjectLensNamed(name string) (SubjectLens, bool) {
	for _, l := range SubjectLenses() {
		if l.Name == name || l.Command == name {
			find := l.Find
			l.Find = func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
				opts Options) (Report, error) {
				return find(ctx, graph.Cached(g), schema, root, opts)
			}
			return l, true
		}
	}

	return SubjectLens{}, false
}

// scope is the controlled footprint of a domain or organization that most
// lenses start from, with the walker that read it.
type scope struct {
	w      *lensWalker
	report *ThirdPartyReport
	root   graph.Asset
	owners []graph.Asset
	// institution are the institution's other organizations, whose
	// holdings are in the footprint too (institutionOrganizations)
	institution []graph.Asset
	owned       map[string]graph.Asset
	order       []string
	// focus are the only types the walk follows, sorted, or nil for all
	focus []string
	// ownDomains are the registered domains of the footprint's names, and
	// ownNets its netblocks.
	ownDomains map[string]bool
	ownNets    []netip.Prefix
}

// witnessedPathLenses are the lenses whose answers cite the footprint walk
// to an asset they name, so the walk keeps how it reached each one.
var witnessedPathLenses = map[string]bool{LensExposure: true}

// summarizeBareAddrLenses are the lenses that report names and services, not
// address space, so their footprint walk keeps only the member addresses of a
// held netblock that host something and summarizes the rest. network,
// geography, coverage and concentration are deliberately absent: they report
// the addresses themselves. vulnerable is covered through services, which it
// builds on; certificates, email and domains already exclude bare addresses
// through their focus.
var summarizeBareAddrLenses = map[string]bool{
	LensCloud:      true,
	LensWeb:        true,
	LensDocuments:  true,
	LensServices:   true,
	LensExposure:   true,
	LensHeaders:    true,
	LensDisclosure: true,
}

// newOwnerScope is the scope of root and the organizations that own it,
// without their footprint: enough for a lens that reads only what is stored
// on the organizations themselves, however much they control.
func newOwnerScope(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, limits LensLimits,
	name string) (*scope, error) {
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return nil, errors.New("the " + name + " lens requires relationship semantics")
	}

	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return nil, errors.New("bounded graph reader required")
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}

	s := &scope{root: root, report: &ThirdPartyReport{Root: root, FootprintTypes: map[string]int{}},
		ownDomains: map[string]bool{}}
	s.w = newLensWalker(ctx, g, bounded, meaning, schema.Relations(), root, s.report)
	s.w.limit(limits)
	if targets := lensFocus(name); len(targets) > 0 {
		s.w.admitOnly = footprintFocusTypes(s.w.relations, meaning, targets)
		s.w.expand = s.w.admitOnly
		s.focus = slices.Sorted(maps.Keys(s.w.admitOnly))
	}
	s.w.summarizeBareAddrs = summarizeBareAddrLenses[name]
	if witnessedPathLenses[name] {
		s.w.parent, s.w.via = map[string]string{}, map[string]graph.Relation{}
	}
	s.w.skipHostedURLs = skipsHostedURLs(name)

	owners, err := s.w.owningOrganizations(root)
	if err != nil {
		return nil, err
	}
	s.owners = owners
	return s, nil
}

// newScope walks the controlled footprint of root and the organizations
// that own it, as the vendors lens does.
func newScope(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, limits LensLimits,
	name string) (*scope, error) {
	s, err := newOwnerScope(ctx, g, schema, root, limits, name)
	if err != nil {
		return nil, err
	}

	// what the institution holds under its other names is its own too, so
	// every lens reads the same footprint (footprintOwners)
	s.institution = institutionOrganizations(s.w.ctx, s.w.graph, root, s.owners)
	roots := append(append([]graph.Asset{root}, s.owners...), s.institution...)

	s.owned, s.order, err = s.w.controlledFootprint(roots)
	if err != nil {
		return nil, err
	}
	for _, id := range s.order {
		a := s.owned[id]
		switch a.Type {
		case "FQDN":
			s.ownDomains[graph.RegisteredDomain(graph.FQDNName(a))] = true
		case "Netblock":
			if p, err := netip.ParsePrefix(graph.ContentString(a, "cidr")); err == nil {
				s.ownNets = append(s.ownNets, p.Masked())
			}
		}
	}

	return s, nil
}

// ownerNames are the labels of the organizations that own the root and of
// the institution's other organizations.
func (s *scope) ownerNames() []string {
	var out []string
	for _, o := range append(append([]graph.Asset(nil), s.owners...), s.institution...) {
		out = append(out, graph.AssetLabel(o))
	}

	return out
}

// spent reports whether the read budget is used up, marking the report
// partial when it is.
func (s *scope) spent() bool {
	if err := s.w.ctx.Err(); err != nil {
		s.w.truncate(err.Error())
		return true
	}
	if s.w.outOfReads() {
		s.w.truncate("database read limit")
		return true
	}

	return false
}

// party names who controls a, as the vendors lens does: its organization,
// the operator of its network or its domain. own is set when it is the
// subject.
func (s *scope) party(a graph.Asset) (string, string, bool, error) {
	d := dependencyScan{w: s.w, owned: s.owned, ownDomains: s.ownDomains, ownNets: s.ownNets}
	name, id, own, _, err := d.party(a)
	return name, id, own, err
}

// subject names the root and its owners for a report heading.
func (s *scope) subject() string {
	label := graph.AssetLabel(s.root)
	for i, o := range s.ownerNames() {
		if i == 0 {
			label += " and " + o
		} else {
			label += ", " + o
		}
	}

	return label
}

// lensBase is what every scoped report carries.
type lensBase struct {
	Root      graph.Asset `json:"root"`
	Owners    []string    `json:"owners,omitempty"`
	Footprint int         `json:"footprint"`
	// FootprintTypes are the only types a lens's walk follows, when it needs
	// no others, and SkippedURLs counts the URLs on its hosts it left out:
	// Footprint then counts less than the subject controls.
	FootprintTypes      []string `json:"footprint_types,omitempty"`
	SkippedURLs         int      `json:"skipped_urls,omitempty"`
	SummarizedAddresses int      `json:"summarized_addresses,omitempty"`
	Reads               int      `json:"reads"`
	Truncated           bool     `json:"truncated"`
	Reason              string   `json:"reason,omitempty"`
}

func (s *scope) base() lensBase {
	return lensBase{Root: s.root, Owners: s.ownerNames(), Footprint: len(s.owned),
		FootprintTypes: s.focus, SkippedURLs: s.report.SkippedURLs,
		SummarizedAddresses: s.report.SummarizedAddresses, Reads: s.report.Reads,
		Truncated: s.report.Truncated, Reason: s.report.Reason}
}

// footprintText words how many controlled assets the lens read, saying when
// that is not all the subject controls.
func (b lensBase) footprintText() string {
	text := fmt.Sprintf("%d controlled asset(s)", b.Footprint)
	switch {
	case len(b.FootprintTypes) > 0:
		return text + " of the kinds this lens reads"
	case b.SkippedURLs > 0:
		return text + ", the URLs on its hosts not counted"
	}
	return text
}

// Partial implements Report.
func (b lensBase) Partial() (bool, string) { return b.Truncated, b.Reason }

// summarizedNote is the header line saying how many held-netblock addresses
// the footprint walk summarized instead of listing, or "" when none were.
func (b lensBase) summarizedNote() string { return summarizedNote(b.SummarizedAddresses) }

func summarizedNote(n int) string {
	if n == 0 {
		return ""
	}

	return fmt.Sprintf("%d address(es) in held netblocks host no stored name or service and were summarized "+
		"rather than counted in the footprint.\n", n)
}

// partialNote ends a report's text with the limit that cut it short.
func (b lensBase) partialNote() string {
	if !b.Truncated {
		return ""
	}

	return " Results are partial (" + b.Reason + ")" + partialAdvice(b.Reason)
}

// partialAdvice is what to do about the reason a run was cut short, as the
// end of a sentence: a longer time for the time limit, the optional limits
// for theirs.
func partialAdvice(reason string) string {
	switch reason {
	case "time limit":
		return "; give the run a longer -timeout to cover more."
	case "controlled asset limit":
		return "; raise or drop -max-assets to cover more."
	case "database read limit":
		return "; raise or drop -max-reads to cover more."
	}
	return "."
}
