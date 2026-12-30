// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/voices"
)

// The admission rule over the catalog's signals: an authority's strong
// signal, or one both sides confirm, is enough alone; any other strong
// signal needs a second party, which a public source is not to the
// candidate; one party's word waits, and so does a candidate with a signal
// against it.
func TestHorizontalAdmission(t *testing.T) {
	const oneHand = "only the candidate and a public source, which anyone can write to, say so"
	for _, tc := range []struct {
		name        string
		ids         []string
		contributed []string
		how         string
		reason      string
	}{
		{"a certificate authority's word", []string{SigCertSubjectOrg}, nil, voices.Alone,
			SigCertSubjectOrg + " is asserted by an authority"},
		{"both sides confirm the host", []string{SigHostInOwnNetwork}, nil, voices.Alone,
			SigHostInOwnNetwork + " is asserted by both sides"},
		{"the candidate's delegation alone", []string{SigNameServerOwn}, nil, voices.Review,
			"only the candidate says so"},
		{"several of the candidate's records", []string{SigNameServerOwn, SigMXOwn, SigSharedFavicon}, nil,
			voices.Review, "only the candidate says so"},
		{"a registrant's text alone", []string{SigRegistrantOrg}, nil, voices.Review, "only the candidate says so"},
		{"the organization's reverse DNS seconds the delegation", []string{SigNameServerOwn, SigReverseDNSOwnNetwork},
			nil, voices.Together, SigNameServerOwn + " (the candidate) with " + SigReverseDNSOwnNetwork +
				" (the organization)"},
		{"a public source does not second the registration", []string{SigRegistrantOrg, SigOfficialWebsite}, nil,
			voices.Review, oneHand},
		{"a public source alone", []string{SigOfficialWebsite}, nil, voices.Review, "only a public source says so"},
		{"nor the candidate's page a public source", []string{SigSharedFavicon, SigOfficialWebsite}, nil,
			voices.Review, oneHand},
		// a website is read only from a profile proved to be the
		// organization's, so the link is the organization's word
		{"a proved profile's link seconds a public source", []string{SigOfficialWebsite, SigProfileWebsite}, nil,
			voices.Together, SigOfficialWebsite + " (a public source) with " + SigProfileWebsite + " (the organization)"},
		{"a proved profile's link seconds the registration", []string{SigRegistrantOrg, SigProfileWebsite}, nil,
			voices.Together, SigRegistrantOrg + " (the candidate) with " + SigProfileWebsite + " (the organization)"},
		{"a proved profile's link alone", []string{SigProfileWebsite}, nil, voices.Review, "no strong signal"},
		{"the organization's homepage seconds a public source", []string{SigOfficialWebsite, SigHomepageLink}, nil,
			voices.Together, SigOfficialWebsite + " (a public source) with " + SigHomepageLink + " (the organization)"},
		{"supporting signals from both sides", []string{SigReverseDNSOwnNetwork, SigResolvesIntoOwnNetwork}, nil,
			voices.Review, "no strong signal"},
		{"a contributed signal is a voice", []string{SigNameServerOwn, SigReverseDNSOwnNetwork, SigOfficialWebsite},
			[]string{SigOfficialWebsite}, voices.Together,
			SigNameServerOwn + " (the candidate) with " + SigReverseDNSOwnNetwork + " (the organization)"},
		{"a contributed public voice does not second the candidate", []string{SigNameServerOwn, SigOfficialWebsite},
			[]string{SigOfficialWebsite}, voices.Review, oneHand},
		{"and never the strong one", []string{SigSharedFavicon, SigOfficialWebsite}, []string{SigOfficialWebsite},
			voices.Review, "no strong signal"},
		{"a signal against the candidate", []string{SigCertSubjectOrg, SigLookalikeName}, nil, voices.Review,
			"a signal counts against it"},
		{"nothing the catalog knows", []string{"no-such-signal"}, nil, voices.Review, "no strong signal"},
	} {
		got := HorizontalAdmission(tc.ids, tc.contributed)
		if got.How != tc.how || got.Reason != tc.reason || got.Admits != (tc.how != voices.Review) {
			t.Errorf("%s: %+v, want %s (%s)", tc.name, got, tc.how, tc.reason)
		}
	}
}

// namedGraph is a fake graph that can look an asset up by a field's value,
// as the database can.
type namedGraph struct{ graphtest.FakeGraph }

func (g namedGraph) ResolveAsset(_ context.Context, s graph.AssetSelector, _ int) (graph.AssetResolution, error) {
	var res graph.AssetResolution
	for _, a := range g.Assets {
		if a.Type == s.Type && graph.ContentString(a, s.Field) == s.Value {
			res.Candidates = append(res.Candidates, graph.OrganizationCandidate{Asset: a})
		}
	}
	return res, nil
}

// A caller that names the organization's own domains is believed, and a
// registration that names the organization is then a candidate's word like
// any other: what the signals are measured against is the named domains,
// not every domain a registrant's text ties to the organization.
func TestRelatedDomainsAnchored(t *testing.T) {
	ctx := context.Background()
	signals := func(r RelatedDomainsReport) map[string][]string {
		out := map[string][]string{}
		for _, d := range r.Domains {
			out[d.Domain] = d.SignalIDs
		}
		return out
	}

	// without names, the two domains registered to the organization are its
	// own, and what shares a name server or a mail host with either is found
	r, err := FindRelatedDomains(ctx, namedGraph{relatedDomainsGraph()}, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(r.OwnDomains)
	if got := signals(r); !slices.Equal(r.OwnDomains, []string{"acme.com", "acme.net"}) ||
		got["acme-labs.org"] == nil || got["acme-mail.org"] == nil {
		t.Fatalf("unanchored: own %v, candidates %v", r.OwnDomains, got)
	}

	// acme.net alone is named: acme.com is a candidate through its
	// registration and its certificate, and its name server is not the
	// organization's, so acme-labs.org, which only shares it, is not found
	r, err = FindRelatedDomainsAnchored(ctx, namedGraph{relatedDomainsGraph()}, nil, "acme",
		[]string{" WWW.Acme.net. ", "acme.net"})
	if err != nil {
		t.Fatal(err)
	}
	got := signals(r)
	if !slices.Equal(r.OwnDomains, []string{"acme.net"}) {
		t.Errorf("anchored: own domains %v, want acme.net once", r.OwnDomains)
	}
	if s := got["acme.com"]; !slices.Equal(s, []string{SigRegistrantOrg, SigCertSubjectOrg}) {
		t.Errorf("acme.com: signals %v, want its registration and its certificate", s)
	}
	if s, ok := got["acme-labs.org"]; ok {
		t.Errorf("acme-labs.org shares a name server with a domain that was not named: %v", s)
	}
	for _, d := range []string{"acme-mail.org", "acme-dns.net", "dmarc-pub-example.org"} {
		if got[d] == nil {
			t.Errorf("%s, tied to the named domain, is missing: %v", d, got)
		}
	}

	// no domain named: nothing is the organization's own, and only what
	// names the organization itself is found
	r, err = FindRelatedDomainsAnchored(ctx, namedGraph{relatedDomainsGraph()}, nil, "acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	got = signals(r)
	if len(r.OwnDomains) != 0 || got["acme-mail.org"] != nil || got["dmarc-pub-example.org"] != nil {
		t.Errorf("no anchors: own %v, candidates %v", r.OwnDomains, got)
	}
	for _, d := range []string{"acme.com", "acme.net", "acme.io", "acme.org"} {
		if got[d] == nil {
			t.Errorf("%s names the organization and is missing: %v", d, got)
		}
	}
}

// The report says what the rule makes of each candidate, and which domains
// were taken as the organization's own.
func TestRelatedDomainsReportSaysWhatWaits(t *testing.T) {
	r, err := FindRelatedDomains(context.Background(), relatedDomainsGraph(), nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Domains {
		want := voices.Review
		switch d.Domain {
		case "acme.com", "acme.io":
			want = voices.Alone
		}
		if d.Admission != want || d.AdmissionReason == "" {
			t.Errorf("%s: admission %q (%s), want %s", d.Domain, d.Admission, d.AdmissionReason, want)
		}
	}

	text := FormatRelatedDomainsReport(r)
	for _, want := range []string{
		"Taken as the organization's own: ",
		"    enough alone: " + SigCertSubjectOrg + " is asserted by an authority\n",
		"    waits for review: only a public source says so\n",
		"    waits for review: no strong signal\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}
