// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// guardGraph is relatedDomainsGraph with a name server inside the
// organization's own domain, ns1.acme.com, that the registrations of three
// more domains name: acmee.com and acmer.com, each one typing mistake from
// acme.com, and acme.org, the same label under another suffix. That is the
// candidate's own word, a strong signal. A public source names acmer.com as
// the organization's website, as the base graph has it name acme.org.
func guardGraph() graphtest.FakeGraph {
	g := relatedDomainsGraph()
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}

	g.Assets["ns_own"] = graph.Asset{ID: "ns_own", Type: "FQDN", Key: "ns1.acme.com",
		Content: map[string]any{"name": "ns1.acme.com"}}
	link("dr1", "ns_own", "name_server")
	for id, domain := range map[string]string{"dr_typo1": "acmee.com", "dr_typo2": "acmer.com", "dr_suffix": "acme.org"} {
		g.Assets[id] = graph.Asset{ID: id, Type: "DomainRecord", Key: domain, Content: map[string]any{"domain": domain}}
		link(id, "ns_own", "name_server")
	}

	g.Assets["site"] = graph.Asset{ID: "site", Type: "URL", Key: "https://acmer.com/",
		Content: map[string]any{"url": "https://acmer.com/"}}
	g.Assets["fq_acmer"] = graph.Asset{ID: "fq_acmer", Type: "FQDN", Key: "acmer.com",
		Content: map[string]any{"name": "acmer.com"}}
	link("acme", "site", "website")
	link("site", "fq_acmer", "domain")
	return g
}

// A candidate one typing mistake from the organization's domain that only
// its own records tie to the organization is held back as a possible
// impersonation, whatever the strength of those records. Another suffix is
// not a typo, and a public source's word does not clear a typo.
func TestTheImpersonationGuard(t *testing.T) {
	r, err := FindRelatedDomains(context.Background(), guardGraph(), nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	find := func(list []HorizontalDomain, domain string) *HorizontalDomain {
		if i := slices.IndexFunc(list, func(d HorizontalDomain) bool { return d.Domain == domain }); i >= 0 {
			return &list[i]
		}
		return nil
	}
	expand, review := HorizontalExpansion(r)

	typo := find(review, "acmee.com")
	if typo == nil || find(expand, "acmee.com") != nil {
		t.Fatalf("acmee.com: expand %v, review %v; want it left for review", expand, review)
	}
	if !slices.Equal(typo.SignalIDs, []string{SigNameServerOwn, SigLookalikeName}) {
		t.Errorf("acmee.com: signals %v", typo.SignalIDs)
	}
	if want := loweredConfidence(t); typo.Confidence != want {
		t.Errorf("acmee.com: confidence %d, want %d, its strong signal's lowered", typo.Confidence, want)
	}
	if !slices.ContainsFunc(typo.Signals, func(s string) bool { return strings.HasPrefix(s, "possible impersonation") }) {
		t.Errorf("acmee.com: the reasons do not say why it is held back: %v", typo.Signals)
	}
	if !OneSidedEvidence(typo.SignalIDs) {
		t.Error("a held-back candidate's evidence must be one-sided, so that no model admits it")
	}

	// A public source names each of the other two as the organization's
	// website. That is no second party to their own name server records, so
	// both wait. The same label under another suffix is no typo and has no
	// negative signal; the typo has it, since whoever registered it can
	// write to a public source too.
	for domain, negative := range map[string]bool{"acme.org": false, "acmer.com": true} {
		d := find(review, domain)
		if d == nil || find(expand, domain) != nil {
			t.Errorf("%s: expand %v, review %v; want it left for review", domain, expand, review)
			continue
		}
		if got := slices.Contains(d.SignalIDs, SigLookalikeName); got != negative {
			t.Errorf("%s: negative signal = %v, want %v", domain, got, negative)
		}
	}
	for _, own := range []string{"acme.com", "acme.net"} {
		if d := find(r.Domains, own); d != nil && slices.Contains(d.SignalIDs, SigLookalikeName) {
			t.Errorf("%s, the organization's own, has the negative signal", own)
		}
	}
}

// A candidate that adds a lure word to the organization's name is held back
// as a typo is (look-alike spellings are tested in package lookalike).
func TestTheImpersonationGuardBeyondTypos(t *testing.T) {
	g := guardGraph()
	for id, domain := range map[string]string{"dr_combo": "acme-login.com", "dr_combo2": "acmesecure.com"} {
		g.Assets[id] = graph.Asset{ID: id, Type: "DomainRecord", Key: domain, Content: map[string]any{"domain": domain}}
		g.Links = append(g.Links, graph.Relation{ID: "name_server" + id, FromID: id, ToID: "ns_own",
			Label: "name_server", Type: "SimpleRelation"})
	}
	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	expand, review := HorizontalExpansion(r)
	for domain, says := range map[string]string{"acme-login.com": `the lure word "login"`,
		"acmesecure.com": `the lure word "secure"`} {
		i := slices.IndexFunc(review, func(d HorizontalDomain) bool { return d.Domain == domain })
		if i < 0 || slices.ContainsFunc(expand, func(d HorizontalDomain) bool { return d.Domain == domain }) {
			t.Errorf("%s: expand %v, review %v; want it left for review", domain, expand, review)
			continue
		}
		d := review[i]
		if !slices.Contains(d.SignalIDs, SigLookalikeName) ||
			!slices.ContainsFunc(d.Signals, func(s string) bool { return strings.Contains(s, says) }) {
			t.Errorf("%s: signals %v %v; want the lookalike signal saying %s", domain, d.SignalIDs, d.Signals, says)
		}
	}
}

// loweredConfidence is the confidence of the own-name-server signal with
// the lookalike signal against it, from the catalog's weights.
func loweredConfidence(t *testing.T) int {
	t.Helper()
	ns, ok := LookupHorizontalSignal(SigNameServerOwn)
	neg, found := LookupHorizontalSignal(SigLookalikeName)
	if !ok || !found {
		t.Fatal("the signals are not in the catalog")
	}
	return int(math.Round(ns.Weight * (1 - neg.Weight) * 100))
}

// A negative signal lowers the confidence by its weight and keeps the set
// from being strong.
func TestNegativeSignalsInTheHorizontalScore(t *testing.T) {
	if _, strong := HorizontalScore([]string{SigNameServerOwn}, nil); !strong {
		t.Fatalf("%s is not strong", SigNameServerOwn)
	}
	want := loweredConfidence(t)
	if c, strong := HorizontalScore([]string{SigNameServerOwn, SigLookalikeName}, nil); strong || c != want {
		t.Errorf("with the negative signal: (%d, %v), want (%d, false)", c, strong, want)
	}
	if c, strong := HorizontalScore([]string{SigLookalikeName}, nil); c != 0 || strong {
		t.Errorf("the negative signal alone: (%d, %v), want (0, false)", c, strong)
	}
	if s, ok := LookupHorizontalSignal(SigLookalikeName); !ok || s.Strength != StrengthNegative ||
		s.AssertedBy != AssertedByCandidate {
		t.Errorf("the catalog entry: %+v", s)
	}
}
