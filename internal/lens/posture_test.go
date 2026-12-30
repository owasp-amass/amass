// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// postureFixture adds to the vendor fixture what the certificates, domains
// and email lenses read: dated certificates, a dated registration with its
// status, a mail exchanger, and SPF and DMARC records.
func postureFixture() graphtest.VendorGraph {
	g := graphtest.VendorFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	cert := func(id, cn, issuer, notBefore, notAfter, alg string) {
		add(id, "TLSCertificate", id, map[string]any{"serial_number": id, "subject_common_name": cn,
			"issuer_common_name": issuer, "not_before": notBefore, "not_after": notAfter, "signature_algorithm": alg})
	}

	// The fixture's certificate covers www and expires in sixteen days.
	cert("cert", "www.owasp.org", "DigiCert TLS RSA SHA256 2020 CA1", "2026-06-01T00:00:00Z",
		"2026-11-30T00:00:00Z", "SHA256-RSA")
	// An old SHA-1 certificate that expired long ago.
	cert("cert-old", "portal.owasp.org", "Old CA", "2019-01-01T00:00:00Z", "2021-01-01T00:00:00Z", "SHA1-RSA")
	link("cert-old", "common_name", "portal.owasp.org")
	// A self-issued wildcard valid a year from April 2026, also covering a
	// partner's name.
	add("*.owasp.org", "FQDN", "*.owasp.org", map[string]any{"name": "*.owasp.org"})
	add("www.partner-co.com", "FQDN", "www.partner-co.com", map[string]any{"name": "www.partner-co.com"})
	cert("cert-wild", "*.owasp.org", "*.owasp.org", "2026-04-01T00:00:00Z", "2027-04-01T00:00:00Z", "SHA256-RSA")
	link("cert-wild", "common_name", "www.owasp.org")
	link("cert-wild", "san_dns_name", "*.owasp.org")
	link("cert-wild", "san_dns_name", "www.partner-co.com")

	// owasp.org's registration and mail.
	dr := g.Assets["dr"]
	dr.Content = map[string]any{"domain": "owasp.org", "created_date": "1993-05-11",
		"expiration_date": "2027-07-31", "status": []any{"server transfer prohibited"}, "dnssec": false}
	g.Assets["dr"] = dr
	for i, e := range g.Links {
		if e.FromID == "owasp.org" && e.ToID == "mx1.pphosted.com" {
			g.Links[i].Content = map[string]any{"header": map[string]any{"rr_type": 15}, "preference": 10}
		}
	}

	add("_dmarc.owasp.org", "FQDN", "_dmarc.owasp.org", map[string]any{"name": "_dmarc.owasp.org"})
	link("owasp.org", "node", "_dmarc.owasp.org")
	g.EvidenceByID = map[string][]graph.Evidence{
		"owasp.org":        {graphtest.TXTRecord("v=spf1 include:spf.protection.outlook.com ~all")},
		"_dmarc.owasp.org": {graphtest.TXTRecord("v=DMARC1; p=none; rua=mailto:dmarc@owasp.org")},
	}

	return g
}

func postureCatalog() graph.SchemaCatalog {
	return graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
}

func TestFindDomains(t *testing.T) {
	defer func(f func() time.Time) { domainsNow = f }(domainsNow)
	domainsNow = func() time.Time { return time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	r, err := FindDomains(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	var owasp DomainEntry
	for _, d := range r.Domains {
		if d.Domain == "owasp.org" {
			owasp = d
		}
	}
	if !owasp.Registered || owasp.Registrar != "EDUCAUSE" || owasp.Expires != "2027-07-31" ||
		len(owasp.NameServers) != 2 {
		t.Fatalf("owasp.org = %+v", owasp)
	}

	got := map[string]bool{}
	for _, f := range r.Findings {
		got[f.Kind+" "+f.Domain] = true
	}
	if !got[DomainExpiring+" owasp.org"] || !got[DomainNoDNSSEC+" owasp.org"] || got[DomainUnlocked+
		" owasp.org"] {
		t.Errorf("findings = %+v", r.Findings)
	}
	if !strings.Contains(r.Text(), "registrar EDUCAUSE, expires 2027-07-31") {
		t.Errorf("report:\n%s", r.Text())
	}

	// Without a lock status, the domain is reported unlocked.
	dr := g.Assets["dr"]
	dr.Content.(map[string]any)["status"] = []any{"active"}
	r, err = FindDomains(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	unlocked := false
	for _, f := range r.Findings {
		unlocked = unlocked || (f.Kind == DomainUnlocked && f.Domain == "owasp.org")
	}
	if !unlocked {
		t.Errorf("an unlocked domain was not reported: %+v", r.Findings)
	}

	// A record that does not say whether it is signed is not called unsigned.
	delete(dr.Content.(map[string]any), "dnssec")
	r, err = FindDomains(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.Kind == DomainNoDNSSEC {
			t.Errorf("an unstated DNSSEC was reported unsigned: %+v", f)
		}
	}
	if !strings.Contains(r.Text(), "DNSSEC not stated") {
		t.Errorf("report:\n%s", r.Text())
	}
}

func TestFindDomainsZoneTransfer(t *testing.T) {
	defer func(f func() time.Time) { domainsNow = f }(domainsNow)
	domainsNow = func() time.Time { return time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	g.EvidenceByID["owasp.org"] = append(g.EvidenceByID["owasp.org"],
		graphtest.SimpleProp("zone_transfer", "ns1.owasp.org"))

	r, err := FindDomains(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	var found bool
	for _, f := range r.Findings {
		if f.Kind == DomainZoneTransfer && f.Domain == "owasp.org" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a zone transfer exposure was not reported: %+v", r.Findings)
	}
	// It is the most severe finding, so it sorts first.
	if r.Findings[0].Kind != DomainZoneTransfer {
		t.Errorf("zone transfer did not sort to the top: %+v", r.Findings)
	}
	if !strings.Contains(r.Text(), "Zone transfer exposed") {
		t.Errorf("report lacks the zone transfer section:\n%s", r.Text())
	}
}

func TestFindEmailSecurity(t *testing.T) {
	g := postureFixture()
	r, err := FindEmailSecurity(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	var owasp MailDomain
	for _, d := range r.Domains {
		if d.Domain == "owasp.org" {
			owasp = d
		}
	}
	if len(owasp.MailServers) != 1 || owasp.DMARCPolicy != "none" || !strings.HasPrefix(owasp.SPF, "v=spf1") {
		t.Fatalf("owasp.org = %+v", owasp)
	}

	got := map[string]bool{}
	for _, f := range r.Findings {
		got[f.Kind+" "+f.Domain] = true
	}
	if !got[EmailSPFSoftfail+" owasp.org"] || !got[EmailDMARCMonitor+" owasp.org"] || got[EmailNoSPF+
		" owasp.org"] {
		t.Errorf("findings = %+v", r.Findings)
	}
	if !strings.Contains(r.Text(), "DMARC monitoring only") {
		t.Errorf("report:\n%s", r.Text())
	}
}

func TestSPFAndDMARCParsing(t *testing.T) {
	for rec, want := range map[string]string{
		"v=spf1 -all":                         "-all",
		"v=spf1 include:_spf.google.com ~all": "~all",
		"v=spf1 +all":                         "+all",
		"v=spf1 a mx all":                     "all",
		"v=spf1 redirect=_spf.example.com":    "",
	} {
		if got := spfAll(rec); got != want {
			t.Errorf("spfAll(%q) = %q, want %q", rec, got, want)
		}
	}
	if p := dmarcTag("v=DMARC1; p=Reject; pct=50", "p"); p != "reject" {
		t.Errorf("policy = %q", p)
	}
	if p := dmarcTag("v=DMARC1; p=quarantine; pct=50", "pct"); p != "50" {
		t.Errorf("pct = %q", p)
	}
}

func TestSubjectLensesAreRegistered(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range SubjectLenses() {
		if l.Name == "" || l.Command == "" || l.Find == nil {
			t.Errorf("incomplete lens %+v", l)
		}
		if !l.NeedsOther && (l.Description == "" || len(l.Examples) == 0) {
			t.Errorf("%s has no planner description or examples", l.Name)
		}
		if len(l.Description) > 240 {
			t.Errorf("%s: the description is long (%d chars); every planner prompt carries it", l.Name,
				len(l.Description))
		}
		if seen[l.Name] || seen[l.Command] {
			t.Errorf("%s is registered twice", l.Name)
		}

		seen[l.Name], seen[l.Command] = true, true
	}
}
