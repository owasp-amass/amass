// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// Fit is how one organization, the subject, relates to another: what a
// person answers when Amass finds the two tied and cannot tell how.
type Fit string

const (
	// FitSame: the two records are one organization.
	FitSame Fit = "same"
	// FitPart: the subject is a part of the other, such as a department.
	FitPart Fit = "part"
	// FitHasPart: the other is a part of the subject.
	FitHasPart Fit = "has_part"
	// FitSubsidiary: the subject is a separate company the other controls.
	FitSubsidiary Fit = "subsidiary"
	// FitHasSubsidiary: the other is a company the subject controls.
	FitHasSubsidiary Fit = "has_subsidiary"
	// FitAffiliate: the two are separate, tied, and neither controls the
	// other, such as a university and its foundation.
	FitAffiliate Fit = "affiliate"
)

// Fits are the answers, in the order they are offered.
var Fits = []Fit{FitSame, FitPart, FitHasPart, FitSubsidiary, FitHasSubsidiary, FitAffiliate}

// Known reports whether f is one of the answers.
func (f Fit) Known() bool { return slices.Contains(Fits, f) }

// Relation is the Open Asset Model relation from one organization to the
// other that records the answer, and whether it leads from the other to the
// subject. FitSame has none: the two records are merged.
func (f Fit) Relation() (label string, fromOther bool) {
	switch f {
	case FitPart:
		return "org_unit", true
	case FitHasPart:
		return "org_unit", false
	case FitSubsidiary:
		return "subsidiary", true
	case FitHasSubsidiary:
		return "subsidiary", false
	case FitAffiliate:
		return "affiliate", true
	}
	return "", false
}

// FitOfRelation is the answer a relation records, for the organization it
// leads to; empty for a relation that is no answer.
func FitOfRelation(label string) Fit {
	for _, f := range []Fit{FitPart, FitSubsidiary, FitAffiliate} {
		if l, _ := f.Relation(); l == label {
			return f
		}
	}
	return ""
}

// BestFit suggests how two organizations relate, from their names and the
// duplicate signals found between them (duplicate_signals.json); it is
// empty when nothing speaks for one answer. It only orders what a person is
// offered and decides nothing.
func BestFit(subject, other string, signals []string) Fit {
	a, b := semantics.OrgNameKey(subject), semantics.OrgNameKey(other)
	has := func(matchers ...string) bool {
		return slices.ContainsFunc(signals, func(id string) bool {
			s, ok := DuplicateSignal(id)
			return ok && slices.Contains(matchers, s.Matcher)
		})
	}
	if a == "" || b == "" {
		return ""
	}

	rules := loadFamilyRules()
	switch {
	case a == b || has(matchSharedIdentifier, matchSharedRegistration, matchBareRecord, matchSameBrand):
		return FitSame
	case onlyAdds(a, b, rules) || onlyAdds(b, a, rules):
		return FitSame
	case affiliateOf(a, b, rules) || affiliateOf(b, a, rules):
		return FitAffiliate
	case unitByName(a, b, rules):
		return FitPart
	case unitByName(b, a, rules):
		return FitHasPart
	case namesAgree(a, b, rules):
		return FitSame
	case has(matchSharedWebsite):
		// one site and two names that have nothing in common: the site's
		// organization and something it runs
		return FitPart
	}
	return ""
}

// SurvivorOf is which of two records of one organization a merge keeps, as
// the duplicate search chooses it, and the one it joins to that.
func SurvivorOf(ctx context.Context, g graph.Graph, a, b graph.Asset) (kept, joined graph.Asset, err error) {
	s := &dupSearch{ctx: ctx, graph: g, profiles: map[string]*orgProfile{}}
	var pair []*orgProfile
	for _, o := range []graph.Asset{a, b} {
		if o.Type != "Organization" {
			return kept, joined, fmt.Errorf("%s is not an organization", graph.AssetLabel(o))
		}
		p, err := s.profile(o)
		if err != nil {
			return kept, joined, err
		}
		pair = append(pair, p)
	}
	first, second := chooseSurvivor(pair[0], pair[1])
	return first.asset, second.asset, nil
}

// affiliateOf reports whether name a has a word of a separate organization
// that serves another (affiliate_words) and b has none.
func affiliateOf(a, b string, rules familyRules) bool {
	return hasPhrase(a, rules.AffiliateWords) && !hasPhrase(b, rules.AffiliateWords)
}

// onlyAdds reports whether name a is b with a word such as foundation, and
// b is no institution, which has a foundation beside it: OWASP Foundation
// is OWASP itself.
func onlyAdds(a, b string, rules familyRules) bool {
	rest, ok := strings.CutPrefix(a, b+" ")
	return ok && slices.Contains(rules.AffiliateWords, rest) &&
		!slices.ContainsFunc(strings.Fields(b), func(w string) bool { return slices.Contains(rules.RenameWords, w) })
}

// hasPartWord reports whether a name has a department's word, or ends in a
// building's.
func hasPartWord(name string, rules familyRules) bool {
	f := strings.Fields(name)
	return hasPhrase(name, rules.DepartmentWords) || len(f) > 1 && slices.Contains(rules.UnitNouns, f[len(f)-1])
}

// unitByName reports whether name a is that of a part of b: it has a
// department's or a building's word that b lacks, or it begins with b's
// name or initials and goes on.
func unitByName(a, b string, rules familyRules) bool {
	if hasPartWord(a, rules) && !hasPartWord(b, rules) {
		return true
	}
	stop := semantics.OrgInitialsStopWords()
	begin := []string{b}
	if initials := abbreviation(b, stop); len(initials) >= 3 {
		begin = append(begin, initials)
	}
	for _, p := range begin {
		if rest, ok := strings.CutPrefix(a, p+" "); ok && !slices.Contains(stop, strings.Fields(rest)[0]) {
			return true
		}
	}
	return false
}

// namesAgree reports whether two names read as one organization's: a
// variant or the initials of the other, the same but for a rename, or
// sharing a distinctive word.
func namesAgree(a, b string, rules familyRules) bool {
	if nameVariant(a, b, rules.GenericWords) || nameVariant(b, a, rules.GenericWords) || renamedNames(a, b) {
		return true
	}
	return sharesAny(distinctiveWords(a), distinctiveWords(b))
}
