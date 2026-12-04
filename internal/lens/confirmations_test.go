// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/voices"
)

// confirmedGraph is relatedDomainsGraph with what an examination stores on
// three candidates. acme-dns.net names ns1.acme.com among its name servers,
// and that server answered for its zone; its DMARC reports go to a mailbox
// at mail.acme.net, a name below one of the organization's domains.
// dmarc-pub-example.org sends its DMARC reports to acme.net, which accepts
// them. acme-mail.org carries an answer from ns1.acme.com without naming
// that server, and its SPF record includes only _spf.acme.net, as the SPF
// record of acme-stranger.org does, which nothing else ties to the
// organization. acme-labs.org has no stored name at all.
func confirmedGraph() graphtest.FakeGraph {
	g := relatedDomainsGraph()
	g.Assets["ns_own"] = graph.Asset{ID: "ns_own", Type: "FQDN", Key: "ns1.acme.com",
		Content: map[string]any{"name": "ns1.acme.com"}}
	g.Links = append(g.Links, graph.Relation{ID: "nsfq_acme_dnsns_own", FromID: "fq_acme_dns", ToID: "ns_own",
		Label: "dns_record", Type: "BasicDNSRelation",
		Content: map[string]any{"header": map[string]any{"rr_type": RRTypeNS}}})

	for id, name := range map[string]string{"mail_own": "mail.acme.net", "spf_own": "_spf.acme.net",
		"fq_stranger": "acme-stranger.org"} {
		g.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
	}
	for _, l := range [][3]string{{"fq_acme_dns", "mail_own", relDMARCReportsTo},
		{"fq_acme_mail", "spf_own", relSPFAuthorizes}, {"fq_stranger", "spf_own", relSPFAuthorizes}} {
		g.Links = append(g.Links, graph.Relation{ID: l[2] + l[0] + l[1], FromID: l[0], ToID: l[1], Label: l[2],
			Type: "SimpleRelation"})
	}

	property := func(id, name, value string) graph.Evidence {
		return graph.Evidence{ID: id, Kind: "SimpleProperty",
			Property: map[string]any{"property_name": name, "property_value": value}}
	}
	g.EvidenceByID = map[string][]graph.Evidence{
		"fq_acme_dns": {
			property("p1", graph.ZoneAnsweredByProp, "NS1.Acme.com."),
			// a server outside the organization's domains confirms nothing
			property("p2", graph.ZoneAnsweredByProp, "dns1.acme-ns.example"),
		},
		"fq_dmarc_pub": {
			property("p3", graph.DMARCAcceptedByProp, "acme.net"),
			// nor does a receiver the candidate's record does not name
			property("p4", graph.DMARCAcceptedByProp, "acme.com"),
		},
		"fq_acme_mail": {property("p5", graph.ZoneAnsweredByProp, "ns1.acme.com")},
	}
	return g
}

// What the organization's side answered about a candidate, with the
// candidate's own record beside it, is a strong signal both sides assert,
// and admits the candidate alone. An answer without the candidate's record,
// or from outside the organization's domains, adds nothing. A candidate's
// mail-policy reference to a name below one of the organization's domains
// counts as one to the domain itself, and proposes no domain. None of it
// happens when the graph cannot look a name up.
func TestConfirmations(t *testing.T) {
	ctx := context.Background()
	r, err := FindRelatedDomains(ctx, namedGraph{confirmedGraph()}, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]HorizontalDomain{}
	for _, d := range r.Domains {
		got[d.Domain] = d
	}

	for domain, want := range map[string]struct {
		signals   []string
		confirmed bool
	}{
		"acme-dns.net":          {[]string{SigSharedNameServer, SigZoneOnOwnServer, SigDMARCReportsTo}, true},
		"dmarc-pub-example.org": {[]string{SigDMARCReportsTo, SigDMARCAccepted}, true},
		// the candidate's own SPF record is one more of its own records
		"acme-mail.org": {[]string{SigSharedMX, SigSPFExclusive}, false},
		"acme-labs.org": {[]string{SigSharedNameServer}, false},
	} {
		d := got[domain]
		if !slices.Equal(d.SignalIDs, want.signals) {
			t.Errorf("%s: signals %v, want %v", domain, d.SignalIDs, want.signals)
			continue
		}
		if (d.Admission == voices.Alone) != want.confirmed {
			t.Errorf("%s: admission %q (%s), confirmed %v", domain, d.Admission, d.AdmissionReason, want.confirmed)
		}
		// the candidate's own record is the confirmation's witness, beside
		// the witness of the signal that found the candidate
		if want.confirmed && len(d.Witness) < 2 {
			t.Errorf("%s: the confirmation has no witness of the candidate's own record: %+v", domain, d.Witness)
		}
	}
	// a reference to a name below the organization's domain proposes nothing
	if d, ok := got["acme-stranger.org"]; ok {
		t.Errorf("acme-stranger.org was proposed by its SPF record alone: %v", d.SignalIDs)
	}
	if d := got["acme-dns.net"]; d.AdmissionReason != SigZoneOnOwnServer+" is asserted by both sides" {
		t.Errorf("acme-dns.net: %s", d.AdmissionReason)
	}
	for _, id := range []string{SigZoneOnOwnServer, SigDMARCAccepted} {
		if s, ok := LookupHorizontalSignal(id); !ok || s.Strength != StrengthStrong || s.AssertedBy != AssertedByMutual {
			t.Errorf("the catalog entry of %s: %+v", id, s)
		}
	}

	// a graph that cannot look a candidate's name up confirms nothing
	r, err = FindRelatedDomains(ctx, confirmedGraph(), nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Domains {
		if slices.Contains(d.SignalIDs, SigZoneOnOwnServer) || slices.Contains(d.SignalIDs, SigDMARCAccepted) ||
			slices.Contains(d.SignalIDs, SigSPFExclusive) {
			t.Errorf("%s was confirmed without a lookup of its name: %v", d.Domain, d.SignalIDs)
		}
	}
}

func TestHostValues(t *testing.T) {
	ev := []graph.Evidence{
		{Property: map[string]any{"property_name": "zone_answered_by", "property_value": "NS2.acme.com."}},
		{Property: map[string]any{"property_name": "ZONE_ANSWERED_BY", "property_value": "ns1.acme.com"}},
		{Property: map[string]any{"property_name": "zone_answered_by", "property_value": "ns1.acme.com"}},
		{Property: map[string]any{"property_name": "zone_answered_by", "property_value": " "}},
		{Property: map[string]any{"property_name": "soa_mname", "property_value": "ns3.acme.com"}},
		{Property: "not a property"},
	}
	if got := hostValues(ev, graph.ZoneAnsweredByProp); !slices.Equal(got, []string{"ns1.acme.com", "ns2.acme.com"}) {
		t.Errorf("values = %v", got)
	}
}
