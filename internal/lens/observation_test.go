// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// observationsOf are a catalog's observations: each name with the signals
// that carry it, sorted.
func observationsOf(signals []OwnershipSignal) map[string][]string {
	out := map[string][]string{}
	for _, s := range signals {
		if s.Observation != "" {
			out[s.Observation] = append(out[s.Observation], s.ID)
		}
	}
	for o := range out {
		slices.Sort(out[o])
	}
	return out
}

// The signals that read one record are named as one observation in the
// catalog. A signal that joins or leaves one changes what a candidate's
// evidence adds up to, so the groups are listed here.
func TestCatalogObservations(t *testing.T) {
	for _, tc := range []struct {
		use  string
		got  map[string][]string
		want map[string][]string
	}{
		{UseOwnedAsset, observationsOf(OwnershipSignals()), map[string][]string{
			"certificate-key":      {"certificate-key-reuse", "certificate-public-key-reuse"},
			"registration-contact": {"shared-registrant-details", "shared-registrant-email-domain"},
			"security-txt-file":    {"security-txt-reference", "security-txt-shared-key"},
			"web-page": {"shared-analytics-id", "shared-favicon", "shared-page-content",
				"shared-page-title"},
			"name-server-set": {"dns-provider-delegation-set", "shared-nameserver-set"},
		}},
		{UseRelatedDomain, observationsOf(HorizontalSignals()), map[string][]string{
			"mx-records":           {SigMXOwn, SigSharedMX},
			"name-server-records":  {SigDNSDelegationSet, SigNameServerOwn, SigSharedNameServer},
			"spf-record":           {SigSPFAuthorizes, SigSPFExclusive},
			"soa-record":           {SigSharedSOAMailbox, SigSOAMailboxOwn},
			"web-page":             {SigSharedAnalyticsID, SigSharedFavicon, SigSharedPageContent},
			"app-association-file": {SigSharedApp, SigSharedAppPublisher, SigSharedVendorApp},
			"ads-txt-file":         {SigAdsOwnedBy, SigSharedAdsSeller},
			"own-ads-txt-file":     {SigAdsOwnerDomain, SigAdsSellerDomain},
			"own-site-link":        {SigHomepageLinkNamed, SigSiteLinkNamed, SigHomepageLink},
		}},
	} {
		if len(tc.got) != len(tc.want) {
			t.Errorf("%s: observations %v, want %v", tc.use, tc.got, tc.want)
		}
		for o, ids := range tc.want {
			slices.Sort(ids)
			if !slices.Equal(tc.got[o], ids) {
				t.Errorf("%s: observation %s is read by %v, want %v", tc.use, o, tc.got[o], ids)
			}
		}
	}

	// no other catalog names one
	for name, signals := range map[string][]OwnershipSignal{"infrastructure": InfrastructureSignals(),
		"duplicates": DuplicateSignals()} {
		if got := observationsOf(signals); len(got) != 0 {
			t.Errorf("%s: observations %v, want none", name, got)
		}
	}
}

func TestValidObservations(t *testing.T) {
	sig := func(id, observation, strength string) OwnershipSignal {
		return OwnershipSignal{ID: id, Observation: observation, Strength: strength}
	}
	for _, tc := range []struct {
		name    string
		signals []OwnershipSignal
		want    string
	}{
		{"none named", []OwnershipSignal{sig("a", "", StrengthStrong), sig("b", "", StrengthSupporting)}, ""},
		{"two share one", []OwnershipSignal{sig("a", "one-record", StrengthStrong),
			sig("b", "one-record", StrengthSupporting)}, ""},
		{"carried by one signal", []OwnershipSignal{sig("a", "one-record", StrengthStrong),
			sig("b", "", StrengthSupporting)}, "no other signal"},
		{"a signal's id", []OwnershipSignal{sig("a", "b", StrengthStrong), sig("b", "b", StrengthSupporting)},
			"is a signal's id"},
		{"not hyphenated", []OwnershipSignal{sig("a", "One Record", StrengthStrong),
			sig("b", "One Record", StrengthSupporting)}, "not a hyphenated name"},
		{"negative", []OwnershipSignal{sig("a", "one-record", StrengthStrong),
			sig("b", "one-record", StrengthNegative)}, "negative signal"},
	} {
		err := validObservations(tc.signals)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error %v, want one saying %q", tc.name, err, tc.want)
		}
	}
}

// Two signals that read one record are one strong signal, not two: they do
// not propose an ownership between them, and add to the score once.
func TestOneObservationProposesNothingAlone(t *testing.T) {
	for _, pair := range [][2]string{
		{"certificate-key-reuse", "certificate-public-key-reuse"},
		{"shared-registrant-details", "shared-registrant-email-domain"},
		{"security-txt-shared-key", "security-txt-reference"},
	} {
		signals := []GapSignal{{Signal: pair[0], Via: "a"}, {Signal: pair[1], Via: "b"}}
		score, decision := ScoreGap(signals, true)
		if decision != GapReview {
			t.Errorf("%v: %s, want review", pair, decision)
		}
		one, _ := ScoreGap(signals[:1], true)
		other, _ := ScoreGap(signals[1:], true)
		if score != max(one, other) {
			t.Errorf("%v: score %v, want the larger of %v and %v", pair, score, one, other)
		}

		// a signal that reads another record still corroborates them
		if _, d := ScoreGap(append(signals, GapSignal{Signal: "txt-verification-token"}), true); d != GapPropose {
			t.Errorf("%v with a verification token: %s, want propose", pair, d)
		}
	}
}

// What a record's signals add up to is what its strongest signal says: the
// strong one of a pair, whichever is found first, and never one that rests
// on what an assistant contributed when another does not.
func TestStrongestSignalSpeaksForAnObservation(t *testing.T) {
	lookup := LookupOwnershipSignal
	for _, tc := range []struct {
		signals []GapSignal
		want    string
	}{
		{[]GapSignal{{Signal: "security-txt-reference"}, {Signal: "security-txt-shared-key"}},
			"security-txt-shared-key"},
		{[]GapSignal{{Signal: "security-txt-shared-key"}, {Signal: "security-txt-reference"}},
			"security-txt-shared-key"},
		{[]GapSignal{{Signal: "shared-registrant-details", Contributed: true},
			{Signal: "shared-registrant-email-domain"}}, "shared-registrant-email-domain"},
		{[]GapSignal{{Signal: "shared-page-title"}, {Signal: "shared-favicon"}, {Signal: "shared-analytics-id"}},
			"shared-analytics-id"},
	} {
		def, _ := lookup(tc.want)
		if got := speakers(tc.signals, lookup)[def.observation()]; got != tc.want {
			t.Errorf("%+v: %s speaks, want %s", tc.signals, got, tc.want)
		}
	}

	// a signal with no named observation speaks for itself, and one found
	// by two routes still counts twice
	twice := []GapSignal{{Signal: "txt-verification-token", Via: "a"}, {Signal: "txt-verification-token", Via: "b"}}
	if got := speakers(twice, lookup)["txt-verification-token"]; got != "txt-verification-token" {
		t.Errorf("a signal alone: %q speaks", got)
	}
	if _, d := ScoreGap(twice, true); d != GapPropose {
		t.Errorf("one signal by two routes: %s, want propose", d)
	}
}

// A person is still shown a candidate whose signals all read one record: a
// copied page is one observation, and worth a look.
func TestOneObservationStillNeedsReview(t *testing.T) {
	page := []GapSignal{{Signal: "shared-favicon"}, {Signal: "shared-page-content"}}
	score, decision := ScoreGap(page, true)
	content, _ := LookupOwnershipSignal("shared-page-content")
	if decision != GapReview || score != content.Weight {
		t.Errorf("a page's two fingerprints: %s at %v, want review at %v", decision, score, content.Weight)
	}
	if _, d := ScoreGap(page[:1], true); d != GapWeak {
		t.Errorf("one fingerprint: %s, want weak", d)
	}
}

// Related-domain signals that read one record are one voice in the
// confidence, at the largest of their weights; signals that read different
// records still add up.
func TestHorizontalScoreCountsAnObservationOnce(t *testing.T) {
	for _, tc := range []struct {
		ids    []string
		want   string
		strong bool
	}{
		{[]string{SigMXOwn, SigSharedMX}, SigMXOwn, true},
		{[]string{SigSharedNameServer, SigDNSDelegationSet, SigNameServerOwn}, SigNameServerOwn, true},
		{[]string{SigSharedFavicon, SigSharedPageContent, SigSharedAnalyticsID}, SigSharedAnalyticsID, true},
		{[]string{SigSharedAppPublisher, SigSharedVendorApp}, SigSharedAppPublisher, false},
		{[]string{SigAdsOwnedBy, SigSharedAdsSeller}, SigSharedAdsSeller, true},
		{[]string{SigSharedSOAMailbox, SigSOAMailboxOwn}, SigSOAMailboxOwn, true},
		{[]string{SigSPFAuthorizes, SigSPFExclusive}, SigSPFExclusive, true},
	} {
		if c, strong := HorizontalScore(tc.ids, nil); c != HorizontalConfidence(tc.want) || strong != tc.strong {
			t.Errorf("%v = (%d, %v), want (%d, %v)", tc.ids, c, strong, HorizontalConfidence(tc.want), tc.strong)
		}
	}

	both, _ := HorizontalScore([]string{SigMXOwn, SigSharedMX, SigNameServerOwn}, nil)
	if both <= HorizontalConfidence(SigNameServerOwn) {
		t.Errorf("MX and NS records together = %d, want more than either", both)
	}
	if two, _ := HorizontalScore([]string{SigMXOwn, SigNameServerOwn}, nil); two != both {
		t.Errorf("a second MX signal changed the confidence: %d, want %d", both, two)
	}
}

// One set of MX records with a host inside the organization's domain and a
// second, shared one gives both signals, and the confidence of one.
func TestMXRecordsAreOneObservation(t *testing.T) {
	g := relatedDomainsGraph()
	fqdn := func(id, name string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
	}
	mx := func(from, to string) {
		g.Links = append(g.Links, graph.Relation{ID: "obs" + from + to, FromID: from, ToID: to,
			Label: "dns_record", Type: "BasicDNSRelation",
			Content: map[string]any{"header": map[string]any{"rr_type": rrTypeMX}}})
	}

	fqdn("mx_own", "mail.acme.net")
	mx("fq_acme_net", "mx_own")
	fqdn("fq_both", "acme-both.org")
	mx("fq_both", "mx_own")
	// the outside mail exchanger acme.net already shares with acme-mail.org
	mx("fq_both", "mx_host")

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Domains {
		if d.Domain != "acme-both.org" {
			continue
		}
		ids := slices.Clone(d.SignalIDs)
		slices.Sort(ids)
		if !slices.Equal(ids, []string{SigMXOwn, SigSharedMX}) {
			t.Errorf("signals %v, want both MX signals", d.SignalIDs)
		}
		if d.Confidence != HorizontalConfidence(SigMXOwn) {
			t.Errorf("confidence %d, want %d: one set of MX records", d.Confidence, HorizontalConfidence(SigMXOwn))
		}
		return
	}
	t.Errorf("acme-both.org is not a candidate: %+v", r.Domains)
}

// A registration contact that shares two different details with the
// organization's (its street address and its mail domain) is two shared
// values and may propose; an exact email address and its own mail domain
// are one value and still need review.
func TestRegistrationContactValuesCountApart(t *testing.T) {
	address := GapSignal{Signal: "shared-registrant-details", Via: "ContactRecord street_address StreetAddress"}
	email := GapSignal{Signal: "shared-registrant-details", Via: "ContactRecord id Identifier"}
	domain := GapSignal{Signal: "shared-registrant-email-domain", Via: "ContactRecord email domain ContactRecord"}

	if _, d := ScoreGap([]GapSignal{address, domain}, true); d != GapPropose {
		t.Errorf("address and mail domain: %s, want propose", d)
	}
	if _, d := ScoreGap([]GapSignal{address, domain}, false); d != GapReview {
		t.Errorf("address and mail domain with nothing to attach: %s, want review", d)
	}
	score, d := ScoreGap([]GapSignal{email, domain}, true)
	if d != GapReview {
		t.Errorf("email address and its mail domain: %s, want review", d)
	}
	if one, _ := ScoreGap([]GapSignal{email}, true); score != one {
		t.Errorf("email address and its mail domain: score %v, want %v", score, one)
	}

	for via, want := range map[string]string{
		"ContactRecord street_address StreetAddress":                 "address",
		"ContactRecord phone Phone, the organization's in 2 sources": "phone",
		"ContactRecord email domain ContactRecord":                   "email",
		"ContactRecord id Identifier":                                "email",
		"a":                                                          "",
		"TLSCertificate subject_key_id TLSCertificate":               "",
	} {
		if got := registrationValue(via); got != want {
			t.Errorf("registrationValue(%q) = %q, want %q", via, got, want)
		}
	}
}
