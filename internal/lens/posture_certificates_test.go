// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

func TestFindCertificates(t *testing.T) {
	defer func(f func() time.Time) { certificateNow = f }(certificateNow)
	certificateNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	// The www certificate is presented for www, which it names, and for the
	// apex, which it does not; the old one has a 1024-bit key.
	old := g.Assets["cert-old"]
	old.Content.(map[string]any)["public_key_algorithm"] = "RSA"
	old.Content.(map[string]any)["public_key_bits"] = 1024
	for _, host := range []string{"www.owasp.org", "owasp.org"} {
		svc := "svc-" + host
		g.Assets[svc] = graph.Asset{ID: svc, Type: "Service", Key: svc,
			Content: map[string]any{"unique_id": svc, "service_type": "web-service"}}
		g.Links = append(g.Links, graph.Relation{ID: host + "-port", FromID: host, ToID: svc, Label: "port",
			Type: "PortRelation", Content: map[string]any{"port_number": 443, "protocol": "TCP"}},
			graph.Relation{ID: svc + "-cert", FromID: svc, ToID: "cert", Label: "certificate", Type: "SimpleRelation"})
	}
	r, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Certificates != 3 {
		t.Fatalf("certificates = %d: %+v", r.Certificates, r.Findings)
	}

	got := map[string]bool{}
	for _, f := range r.Findings {
		got[f.Kind+" "+f.Subject] = true
	}
	for _, want := range []string{CertExpiring + " www.owasp.org", CertExpired + " portal.owasp.org",
		CertWeak + " portal.owasp.org", CertSelfIssued + " *.owasp.org", CertOverlong + " *.owasp.org",
		CertWildcard + " *.owasp.org", CertShared + " *.owasp.org", CertMismatch + " www.owasp.org",
		CertWeakKey + " portal.owasp.org"} {
		if !got[want] {
			t.Errorf("missing %s in %+v", want, r.Findings)
		}
	}
	if got[CertOverlong+" portal.owasp.org"] {
		t.Error("a certificate issued before the validity rules was called overlong")
	}
	if r.Findings[0].Kind != CertExpired {
		t.Errorf("findings are not ordered by severity: %+v", r.Findings)
	}

	text := r.Text()
	for _, f := range r.Findings {
		if f.Kind == CertMismatch && (!strings.Contains(f.Detail, "presented for owasp.org,") ||
			strings.Contains(f.Detail, "www.owasp.org")) {
			t.Errorf("name mismatch = %+v", f)
		}
	}
	for _, w := range []string{"Issued by:", "DigiCert", "Expiring soon (1)", "signed with SHA1-RSA",
		"a 1024-bit RSA key",
		"also covers names of partner-co.com"} {
		if !strings.Contains(text, w) {
			t.Errorf("report lacks %q:\n%s", w, text)
		}
	}
}

func TestCAAAuthorizedCAs(t *testing.T) {
	cas := caaAuthorizedCAs([]string{
		`0 issue "letsencrypt.org"`,
		`0 issuewild "digicert.com; cansignhttpexchanges=yes"`,
		`0 iodef "mailto:security@owasp.org"`,
		`0 issue ";"`,
	})
	want := []string{"digicert.com", "letsencrypt.org"}
	if len(cas) != len(want) {
		t.Fatalf("authorized CAs = %v, want %v", cas, want)
	}
	for i := range want {
		if cas[i] != want[i] {
			t.Fatalf("authorized CAs = %v, want %v", cas, want)
		}
	}
	// A policy of only iodef (no issue/issuewild) authorizes no CA.
	if cas := caaAuthorizedCAs([]string{`0 iodef "mailto:x@y"`}); len(cas) != 0 {
		t.Errorf("iodef-only policy authorized %v", cas)
	}
}

func TestFindCertificatesCAA(t *testing.T) {
	defer func(f func() time.Time) { certificateNow = f }(certificateNow)
	certificateNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	// Without CAA on the apex, the lens reports a no_caa finding.
	g := postureFixture()
	r, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedCAs) != 0 {
		t.Errorf("authorized CAs without a policy = %+v", r.AuthorizedCAs)
	}
	noCAA := false
	for _, f := range r.Findings {
		if f.Kind == CertNoCAA {
			noCAA = true
		}
	}
	if !noCAA {
		t.Errorf("a domain without CAA was not flagged: %+v", r.Findings)
	}

	// With a CAA policy, the lens reports the authorized CAs and no finding.
	g = postureFixture()
	g.EvidenceByID["owasp.org"] = append(g.EvidenceByID["owasp.org"],
		graphtest.CAARecord(`0 issue "letsencrypt.org"`),
		graphtest.CAARecord(`0 issuewild "digicert.com"`))
	r, err = FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedCAs) != 1 || r.AuthorizedCAs[0].Domain != "owasp.org" ||
		len(r.AuthorizedCAs[0].CAs) != 2 {
		t.Fatalf("authorized CAs = %+v", r.AuthorizedCAs)
	}
	for _, f := range r.Findings {
		if f.Kind == CertNoCAA {
			t.Errorf("a domain with a CAA policy was flagged no_caa: %+v", r.Findings)
		}
	}
	if !strings.Contains(r.Text(), "Authorized to issue (CAA):") {
		t.Errorf("report lacks the CAA section:\n%s", r.Text())
	}
}

// A certificate that names its subject only in its alternative names is
// reported by the first name it covers.
func TestFindCertificatesWithoutCommonName(t *testing.T) {
	defer func(f func() time.Time) { certificateNow = f }(certificateNow)
	certificateNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	g.Assets["cert-san"] = graph.Asset{ID: "cert-san", Type: "TLSCertificate", Key: "cert-san",
		Content: map[string]any{"serial_number": "cert-san", "subject_common_name": "",
			"issuer_common_name": "R10", "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-04-01T00:00:00Z",
			"signature_algorithm": "SHA256-RSA"}}
	g.Links = append(g.Links, graph.Relation{ID: "cert-san-san", FromID: "cert-san", ToID: "www.owasp.org",
		Label: "san_dns_name", Type: "SimpleRelation"})

	r, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Certificates != 4 {
		t.Fatalf("certificates = %d: %+v", r.Certificates, r.Findings)
	}
	found := false
	for _, f := range r.Findings {
		if f.ID == "cert-san" {
			found = true
			if f.Kind != CertExpired || f.Subject != "www.owasp.org" {
				t.Errorf("the certificate without a common name was reported as %s %q", f.Kind, f.Subject)
			}
		}
	}
	if !found {
		t.Errorf("the certificate without a common name was not reported: %+v", r.Findings)
	}
}

func TestFindCertificatesMarkCertificate(t *testing.T) {
	defer func(f func() time.Time) { certificateNow = f }(certificateNow)
	certificateNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	add("cert-vmc", "TLSCertificate", "cert-vmc", map[string]any{"serial_number": "77",
		"subject_common_name": "OWASP Foundation", "issuer_common_name": "DigiCert Verified Mark RSA4096 SHA256 2021 CA1",
		"not_before": "2026-06-01T00:00:00Z", "not_after": "2027-06-01T00:00:00Z", "signature_algorithm": "SHA256-RSA",
		"ext_key_usage": []any{"Brand Indicator for Message Identification"}})
	link("cert-vmc", "san_dns_name", "owasp.org")
	add("cr-vmc", "ContactRecord", "x509 Certificate: 77, Subject", map[string]any{
		"discovered_at": "x509 Certificate: 77, Subject"})
	link("cert-vmc", "subject_contact", "cr-vmc")
	link("cr-vmc", "organization", "owasp")
	add("tm", "Identifier", "trademark:US:1234567", map[string]any{"unique_id": "trademark:US:1234567",
		"id": "US:1234567", "id_type": "trademark"})
	add("lei", "Identifier", "lei:5493001KJTIIGC8Y1R12", map[string]any{"unique_id": "lei:5493001KJTIIGC8Y1R12",
		"id": "5493001KJTIIGC8Y1R12", "id_type": "lei"})
	link("cr-vmc", "id", "tm")
	link("cr-vmc", "id", "lei")
	// the BIMI record's logo, and the trademark office as the registration's
	// issuing authority
	add("logo", "URL", "https://owasp.org/logo.svg", map[string]any{"url": "https://owasp.org/logo.svg",
		"host": "owasp.org", "path": "/logo.svg"})
	link("cr-vmc", "url", "logo")
	add("cr-office", "ContactRecord", "x509 Certificate: 77, Trademark Office", map[string]any{
		"discovered_at": "x509 Certificate: 77, Trademark Office"})
	add("uspto", "Organization", "uspto", map[string]any{"name": "USPTO"})
	link("tm", "issuing_authority", "cr-office")
	link("cr-office", "organization", "uspto")
	g.EvidenceByID["cr-vmc"] = []graph.Evidence{graphtest.SimpleProp("mark_type", "Registered Mark"),
		graphtest.SimpleProp("word_mark", "OWASP")}

	r, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.MarkCertificates) != 1 {
		t.Fatalf("mark certificates = %+v, want one", r.MarkCertificates)
	}
	m := r.MarkCertificates[0]
	want := MarkCertificate{Subject: "OWASP Foundation", ID: "cert-vmc", Issuer: m.Issuer,
		NotAfter: "2027-06-01T00:00:00Z", Domains: []string{"owasp.org"}, Organization: "OWASP Foundation",
		MarkType: "Registered Mark", WordMark: "OWASP", Trademark: "US:1234567", TrademarkOffice: "USPTO",
		LEI: "5493001KJTIIGC8Y1R12", Logo: "https://owasp.org/logo.svg"}
	if m.Issuer == "" || !reflect.DeepEqual(m, want) {
		t.Fatalf("mark certificate = %+v\nwant %+v", m, want)
	}

	text := r.Text()
	for _, w := range []string{"Mark certificates (BIMI):", "verified organization OWASP Foundation",
		"trademark US:1234567 (USPTO)", "word mark OWASP", "LEI 5493001KJTIIGC8Y1R12"} {
		if !strings.Contains(text, w) {
			t.Errorf("report lacks %q:\n%s", w, text)
		}
	}
	// the ordinary certificates are not mark certificates
	for _, f := range r.Facts() {
		if strings.HasPrefix(f, "mark_certificate ") && f != "mark_certificate OWASP Foundation" {
			t.Errorf("unexpected fact %q", f)
		}
	}
}

func TestMarkCertificateIsNotOverlong(t *testing.T) {
	defer func(f func() time.Time) { certificateNow = f }(certificateNow)
	certificateNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	g.Assets["cert-vmc"] = graph.Asset{ID: "cert-vmc", Type: "TLSCertificate", Key: "cert-vmc",
		Content: map[string]any{"serial_number": "77", "subject_common_name": "OWASP Foundation",
			"issuer_common_name": "Mark CA", "not_before": "2026-06-01T00:00:00Z", "not_after": "2027-06-01T00:00:00Z",
			"signature_algorithm": "SHA256-RSA", "ext_key_usage": []any{"Brand Indicator for Message Identification"}}}
	g.Links = append(g.Links, graph.Relation{ID: "vmc-san", FromID: "cert-vmc", ToID: "owasp.org",
		Label: "san_dns_name", Type: "SimpleRelation"})

	r, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.ID == "cert-vmc" && f.Kind == CertOverlong {
			t.Errorf("a mark certificate was held to the TLS validity limit: %+v", f)
		}
	}
	if len(r.MarkCertificates) != 1 {
		t.Errorf("mark certificates = %+v, want one", r.MarkCertificates)
	}
}
