// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The tests here store one record that two signals read, show that both
// signals are found for the candidate, and that together they decide what
// one of them decides: the record is one observation.

// oneObservation checks that the candidate has every signal of ids, and
// waits for review rather than being proposed.
func oneObservation(t *testing.T, r lens.OwnershipGapReport, candidate string, ids ...string) *lens.GapCandidate {
	t.Helper()

	c := candidateByID(r, candidate)
	if c == nil {
		t.Fatalf("%s is not a candidate: %+v", candidate, r.Candidates)
	}
	for _, id := range ids {
		if !slices.Contains(signalIDs(c), id) {
			t.Errorf("%s signals = %v, want %s among them", candidate, signalIDs(c), id)
		}
	}
	if c.Decision != lens.GapReview {
		t.Errorf("%s: %s on %v, want review: its signals read one record", candidate, c.Decision, signalIDs(c))
	}
	return c
}

// A certificate with the key of one of OWASP's has its subject key
// identifier and the hash of its public key: two strong signals, one key.
func TestOneCertificateKeyIsOneObservation(t *testing.T) {
	g := signalsFixture()
	for _, id := range []string{"cert", "cert-portal"} {
		a := g.Assets[id]
		// a public issuer, so that the key is all the certificates share
		a.Content.(map[string]any)["issuer_common_name"] = "R3"
		a.Content.(map[string]any)["public_key_sha256"] = strings.Repeat("ab", 32)
		g.Assets[id] = a
	}

	oneObservation(t, signalsReport(t, g), "owasp-portal.net", "certificate-key-reuse",
		"certificate-public-key-reuse")
}

// A registration contact with the mailbox of OWASP's own contact shares
// the address and, with it, the mail domain: two strong signals, one
// mailbox a registrant typed in.
func TestOneRegistrationContactIsOneObservation(t *testing.T) {
	g := signalsFixture()
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	g.Assets["email:admin@owasp.org"] = graph.Asset{ID: "email:admin@owasp.org", Type: "Identifier",
		Key: "email:admin@owasp.org", Content: map[string]any{"id": "admin@owasp.org", "id_type": "email"}}
	link("cr-owasp", "id", "email:admin@owasp.org")

	const domain = "owasp-labs.org"
	g.Assets[domain] = graph.Asset{ID: domain, Type: "FQDN", Key: domain, Content: map[string]any{"name": domain}}
	g.Assets["dr-"+domain] = graph.Asset{ID: "dr-" + domain, Type: "DomainRecord", Key: domain,
		Content: map[string]any{"domain": domain}}
	g.Assets["cr-labs"] = graph.Asset{ID: "cr-labs", Type: "ContactRecord", Key: "https://rdap.example/cr-labs"}
	link(domain, "registration", "dr-"+domain)
	link("dr-"+domain, "registrant_contact", "cr-labs")
	link("cr-labs", "id", "email:admin@owasp.org")

	oneObservation(t, signalsReport(t, g), "cr-labs", "shared-registrant-details",
		"shared-registrant-email-domain")
}

// A security.txt that gives the Encryption key of OWASP's file and a
// policy URL at owasp.org is one file its site's operator wrote.
func TestOneSecurityTxtIsOneObservation(t *testing.T) {
	g := newEvidenceGraph()
	key := "https://keys.openpgp.org/vks/v1/by-fingerprint/ABCD1234"
	g.add("url-key", "URL", key, map[string]any{"url": key, "host": "keys.openpgp.org"})
	policy := "https://owasp.org/security-policy"
	g.add("url-policy", "URL", policy, map[string]any{"url": policy, "host": "owasp.org"})

	secTxt := func(host string) string {
		file, cr := "file-"+host, "sectxt-"+host
		u := "https://" + host + "/.well-known/security.txt"
		g.add(file, "URL", u, map[string]any{"url": u, "host": host, "path": "/.well-known/security.txt"})
		g.add(cr, "ContactRecord", u, map[string]any{"discovered_at": u})
		g.link(file, "domain", host, "SimpleRelation")
		g.link(file, "contact", cr, "SimpleRelation")
		return cr
	}
	encryption := func(cr string) {
		edge := g.link(cr, "url", "url-key", "SimpleRelation")
		g.EvidenceByID[edge] = []graph.Evidence{graphtest.SimpleProp("security_txt_field", "encryption")}
	}

	encryption(secTxt("owasp.org"))
	g.fqdn("sec-partner.example")
	cr := secTxt("sec-partner.example")
	encryption(cr)
	g.link(cr, "url", "url-policy", "SimpleRelation")

	oneObservation(t, signalsReport(t, g), "sec-partner.example", "security-txt-shared-key",
		"security-txt-reference")
}

// A copy of one of OWASP's pages carries its analytics ID, its content and
// its title: one page. It adds to the score what its strongest fingerprint
// does, and still waits for a person.
func TestOnePageIsOneObservation(t *testing.T) {
	g := webSignalsFixture()
	fp := func(subject, idType, value string) {
		id := idType + ":" + value
		g.Assets[id] = graph.Asset{ID: id, Type: "Identifier", Key: id,
			Content: map[string]any{"id_type": idType, "id": value}}
		g.Links = append(g.Links, graph.Relation{ID: subject + "-fingerprint-" + id, FromID: subject, ToID: id,
			Label: "fingerprint", Type: "SimpleRelation"})
	}

	const copied = "copied-site.example"
	g.Assets[copied] = graph.Asset{ID: copied, Type: "FQDN", Key: copied, Content: map[string]any{"name": copied}}
	g.Assets["svc-copy"] = graph.Asset{ID: "svc-copy", Type: "Service", Key: "svc-copy",
		Content: map[string]any{"unique_id": "svc-copy"}}
	g.Links = append(g.Links, graph.Relation{ID: copied + "-port-svc-copy", FromID: copied, ToID: "svc-copy",
		Label: "port", Type: "PortRelation"})

	body := strings.Repeat("c0", 32)
	fp("svc-www", fingerprint.BodySHA256, body)
	fp("svc-copy", fingerprint.BodySHA256, body)
	fp("svc-copy", fingerprint.AnalyticsID, "GTM-K9X2ZQ")
	fp("svc-copy", fingerprint.Title, "OWASP Foundation Alumni Portal")

	c := oneObservation(t, signalsReport(t, g), copied, "shared-analytics-id", "shared-page-content",
		"shared-page-title")
	if def, _ := lens.LookupOwnershipSignal("shared-analytics-id"); c.Score != def.Weight {
		t.Errorf("score %v, want %v: the page counts as its analytics ID", c.Score, def.Weight)
	}
}

// hamco.org's NS record names OWASP's name server: the strong self-hosted
// DNS signal, while the record is seen with the name. When the name was
// seen again long after the record was last seen, the signal is stale and
// no longer the strong one.
func TestStaleNameServerRecordIsNotStrong(t *testing.T) {
	seen := func(day int) time.Time {
		return time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, day)
	}
	report := func(recordDay int) *lens.GapCandidate {
		t.Helper()

		g := signalsFixture()
		a := g.Assets["hamco.org"]
		a.LastSeen = seen(100)
		g.Assets["hamco.org"] = a
		for i, l := range g.Links {
			if l.FromID == "hamco.org" && l.Label == "dns_record" {
				g.Links[i].LastSeen = seen(recordDay)
			}
		}

		c := candidateByID(signalsReport(t, g), "hamco.org")
		if c == nil || !slices.Equal(signalIDs(c), []string{"self-hosted-dns"}) {
			t.Fatalf("hamco.org = %+v", c)
		}
		return c
	}

	fresh := report(95)
	if slices.ContainsFunc(fresh.Signals, func(s lens.GapSignal) bool { return s.Stale }) || fresh.Decision != lens.GapReview {
		t.Errorf("a record seen 5 days before the name: %s, %+v; want the strong signal", fresh.Decision, fresh.Signals)
	}

	stale := report(0)
	if !slices.ContainsFunc(stale.Signals, func(s lens.GapSignal) bool {
		return s.Stale && strings.Contains(s.Via, " NS ")
	}) {
		t.Errorf("a record not seen for 100 days is not marked stale: %+v", stale.Signals)
	}
	if rank := map[string]int{lens.GapWeak: 0, lens.GapReview: 1, lens.GapPropose: 2}; rank[stale.Decision] > rank[fresh.Decision] {
		t.Errorf("stale evidence decided %s, fresh evidence %s", stale.Decision, fresh.Decision)
	}
}
