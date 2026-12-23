// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// An observable's identifier is the one the STIX 2.1 reference library
// derives for the same object, so that a platform holding it keeps one.
// The expected values were made with that library.
func TestObservableIDs(t *testing.T) {
	for want, got := range map[string]string{
		"ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4":         observableID(typeIPv4, map[string]any{"value": "198.51.100.3"}),
		"ipv4-addr--1ea47840-aa39-5aa8-b4a2-cd203eb6662a":         observableID(typeIPv4, map[string]any{"value": "198.51.100.0/24"}),
		"ipv6-addr--6469e3a9-b053-5e34-a025-9396ae051d26":         observableID(typeIPv6, map[string]any{"value": "2001:db8::1"}),
		"ipv6-addr--8da31feb-e0f9-54c3-ab30-bd8ccea361dd":         observableID(typeIPv6, map[string]any{"value": "2001:db8::/32"}),
		"domain-name--bedb4899-d24b-5401-bc86-8f6b4cc18ec7":       observableID(typeDomain, map[string]any{"value": "example.com"}),
		"domain-name--dbf3aff2-b3cd-57d2-9616-0ddfde9d01ad":       observableID(typeDomain, map[string]any{"value": "bücher.example"}),
		"autonomous-system--9ad79ee3-2fde-5015-b0cc-7a96404effca": observableID(typeAS, map[string]any{"number": 64496}),
		"autonomous-system--0a5f7072-df00-5729-9f0a-4eb18631a446": observableID(typeAS, map[string]any{"number": 64500}),
		"url--47c3cf9a-5027-5bf0-997a-017c7edc7c55": observableID(typeURL,
			map[string]any{"value": "https://example.com/research/index.html"}),
		"url--62766607-4171-5631-b8c9-6c3aba4f41cb": observableID(typeURL,
			map[string]any{"value": `https://www.example.com/a?b=1&c=<d>"e"\f`}),
		"url--9d4c6efc-2efc-531d-9a5c-baa46abd0274": observableID(typeURL,
			map[string]any{"value": "https://example.com/ x\ty"}),
		"x509-certificate--733cc3d5-fc53-5e63-beee-62cce1423ffc": observableID(typeCertificate,
			map[string]any{"serial_number": "1234"}),
		"software--50a2639c-20b1-53a0-b8db-2936ff60fb5f":     observableID(typeSoftware, map[string]any{"name": "nginx"}),
		"software--093a0343-5012-57d9-9791-ad42784cd4b9":     observableID(typeSoftware, map[string]any{"name": "nginx 1.18.0"}),
		"user-account--6a52036f-366b-538a-a9bf-4baf8a9848d6": observableID(typeAccount, map[string]any{"user_id": "123456789012"}),
	} {
		if got != want {
			t.Errorf("identifier %s, want %s", got, want)
		}
	}
	// an identifier Amass derives is never in the observables' namespace
	if a, b := derivedID(typeInfra, "service", "www.acme.example:443"), derivedID(typeInfra, "service",
		"www.acme.example:443"); a != b || !strings.HasPrefix(a, "infrastructure--") || a[30] != '5' {
		t.Errorf("derived identifiers %s and %s", a, b)
	}
}

func sampleInput() Input {
	asset := func(kind, name, typ string, addresses ...string) export.Asset {
		return export.Asset{Schema: export.AssetSchema, Subject: "Acme Example", SubjectType: "Organization",
			Kind: kind, Asset: name, AssetType: typ, Addresses: addresses, Owner: "Acme Example",
			FirstStored: "2026-03-01T10:00:00Z", LastSeen: "2026-12-01T10:00:00Z"}
	}
	org := asset("organization", "Acme Holdings", "Organization")
	org.Owner = ""
	return Input{Subject: "Acme Example", SubjectType: "Organization",
		Assets: []export.Asset{
			asset("domain", "acme.example", "FQDN"),
			asset("name", "www.acme.example", "FQDN", "198.51.100.10", "2001:db8::10"),
			asset("address", "203.0.113.11", "IPAddress"),
			asset("network", "203.0.113.0/24", "Netblock"),
			asset("asn", "64500", "AutonomousSystem"),
			asset("certificate", "0a1b2c", "TLSCertificate"),
			asset("service", "www.acme.example:443", "Service"),
			asset("service", "[2001:db8::10]:udp:53", "Service"),
			asset("url", "https://www.acme.example/login?next=/a&b=c", "URL"),
			asset("bucket", "acme-backups", "CloudResource"),
			asset("account", "123456789012", "Account"),
			asset("software", "nginx 1.18.0", "Product"),
			org,
		},
		Findings: []export.Finding{
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "vulns",
				Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
				Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "CVE-2021-23017",
				CVSS: 7.7, KnownExploited: true, Software: "nginx 1.18.0", Detail: "A resolver flaw.",
				AttackStep: "Exploit a public service", Tactic: "Initial Access", Techniques: []string{"T1190"},
				Fix: "Update the software."},
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "exposure",
				Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
				Asset: "vpn.acme.example", AssetType: "FQDN", AttackStep: "Use a remote service",
				Tactic: "Initial Access", Techniques: []string{"T1133", "T1190"}},
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "exposure",
				Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
				Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7"},
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "exposure",
				Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
				Asset: "53/udp", AssetType: "Service"},
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "people",
				Kind: "named_staff", Title: "Staff named in public records", Severity: "low",
				Asset: "Pat Example", AssetType: "Person", Detail: "Named in a registration."},
			{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "people",
				Kind: "named_staff", Title: "Staff named in public records", Severity: "low", Count: 14},
		},
		Origins:    map[string]string{"203.0.113.0/24": "64500", "203.0.113.11": "64500", "198.51.100.10": "64511"},
		Techniques: map[string]string{"T1190": "Exploit Public-Facing Application"},
		Tactics:    map[string][]string{"T1190": {"Initial Access"}},
	}
}

func build(t *testing.T, in Input, opt Options) (Bundle, map[string]Object) {
	t.Helper()
	if opt.At.IsZero() {
		opt.At = time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	}
	b, err := Build(in, opt)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Object{}
	for _, o := range b.Objects {
		if _, twice := by[o.ID]; twice {
			t.Errorf("%s is in the bundle twice", o.ID)
		}
		by[o.ID] = o
	}
	return b, by
}

// related reports whether the bundle relates one object to another.
func related(by map[string]Object, from, kind, to string) bool {
	for _, o := range by {
		if o.Type == typeRelationship && o.SourceRef == from && o.RelationshipType == kind && o.TargetRef == to {
			return true
		}
	}
	return false
}

// A bundle holds the subject's assets as observables and infrastructure,
// how they relate, who they are attributed to, and what was found as
// notes, vulnerabilities and attack patterns, all in one report and all
// marked TLP:AMBER unless another mark is named.
func TestBuild(t *testing.T) {
	b, by := build(t, sampleInput(), Options{})
	if b.Type != "bundle" || !strings.HasPrefix(b.ID, "bundle--") {
		t.Errorf("bundle %s %s", b.Type, b.ID)
	}
	id := func(objectType, property, value string) string {
		for _, o := range by {
			if o.Type != objectType {
				continue
			}
			if got := map[string]string{"value": o.Value, "name": o.Name, "serial": o.SerialNumber,
				"user": o.UserID}[property]; got == value {
				return o.ID
			}
		}
		t.Errorf("no %s with %s %q", objectType, property, value)
		return ""
	}
	www, v4, v6 := id(typeDomain, "value", "www.acme.example"), id(typeIPv4, "value", "198.51.100.10"),
		id(typeIPv6, "value", "2001:db8::10")
	network, held := id(typeIPv4, "value", "203.0.113.0/24"), id(typeIPv4, "value", "203.0.113.11")
	web, dns := id(typeInfra, "name", "www.acme.example:443"), id(typeInfra, "name", "[2001:db8::10]:udp:53")
	acme, software := id(typeIdentity, "name", "Acme Example"), id(typeSoftware, "name", "nginx 1.18.0")
	cve, exploit := id(typeVulnerability, "name", "CVE-2021-23017"),
		id(typeAttackPattern, "name", "Exploit Public-Facing Application")
	id(typeDomain, "value", "acme.example")
	id(typeCertificate, "serial", "0a1b2c")
	id(typeAccount, "user", "123456789012")
	id(typeInfra, "name", "acme-backups")
	id(typeIdentity, "name", "Acme Holdings")
	id(typeURL, "value", "https://www.acme.example/login?next=/a&b=c")
	id(typeAttackPattern, "name", "T1133")

	var own, cdn string
	for _, o := range by {
		switch {
		case o.Type == typeAS && o.Number == 64500:
			own = o.ID
		case o.Type == typeAS && o.Number == 64511:
			cdn = o.ID
		}
	}
	for name, ok := range map[string]bool{
		"a name resolves to its addresses":        related(by, www, relResolvesTo, v4) && related(by, www, relResolvesTo, v6),
		"an address belongs to its AS":            related(by, held, relBelongsTo, own) && related(by, v4, relBelongsTo, cdn),
		"a network belongs to its AS":             related(by, network, relBelongsTo, own),
		"a service consists of its host":          related(by, web, relConsistsOf, www) && related(by, dns, relConsistsOf, v6),
		"an asset is attributed to its owner":     related(by, www, relRelatedTo, acme) && related(by, web, relRelatedTo, acme),
		"software has its vulnerability":          related(by, software, relHas, cve),
		"a service has the vulnerability":         related(by, web, relHas, cve),
		"a service consists of what it runs":      related(by, web, relConsistsOf, software),
		"a technique targets the vulnerability":   related(by, exploit, relTargets, cve),
		"an address a name points at is no asset": !related(by, v4, relRelatedTo, acme),
	} {
		if !ok {
			t.Errorf("not so: %s", name)
		}
	}

	var report Object
	notes := 0
	for _, o := range b.Objects {
		data, _ := json.Marshal(o)
		if strings.Contains(string(data), "Pat Example") {
			t.Errorf("a person is named: %s", data)
		}
		if o.Type != typeMarking && (len(o.ObjectMarkingRefs) != 1 || o.ObjectMarkingRefs[0] != tlpIDs[TLPAmber]) {
			t.Errorf("%s is not marked TLP:AMBER: %v", o.ID, o.ObjectMarkingRefs)
		}
		if o.SpecVersion != SpecVersion {
			t.Errorf("%s: spec_version %q", o.ID, o.SpecVersion)
		}
		switch {
		case observable(o.Type):
			if o.Created != "" || o.Modified != "" || o.CreatedBy != "" {
				t.Errorf("an observable carries times or a maker: %+v", o)
			}
		case o.Type == typeMarking:
		default:
			if o.Created == "" || o.Modified == "" || o.Modified < o.Created {
				t.Errorf("%s: created %q, modified %q", o.ID, o.Created, o.Modified)
			}
			if o.Type == typeIdentity && o.Name == Producer {
				if o.CreatedBy != "" {
					t.Errorf("the producer was made by %s", o.CreatedBy)
				}
			} else if maker := by[o.CreatedBy]; maker.Name != Producer {
				t.Errorf("%s was made by %q", o.ID, o.CreatedBy)
			}
		}
		switch o.Type {
		case typeReport:
			report = o
		case typeNote:
			notes++
			if o.Content == "" || len(o.ObjectRefs) == 0 {
				t.Errorf("a note says nothing or is about nothing: %+v", o)
			}
			for _, ref := range o.ObjectRefs {
				if _, ok := by[ref]; !ok {
					t.Errorf("a note is about %s, which is not in the bundle", ref)
				}
			}
		case typeRelationship:
			if _, ok := by[o.SourceRef]; !ok {
				t.Errorf("a relationship from %s, which is not in the bundle", o.SourceRef)
			}
			if _, ok := by[o.TargetRef]; !ok {
				t.Errorf("a relationship to %s, which is not in the bundle", o.TargetRef)
			}
		}
	}
	if notes != 6 {
		t.Errorf("%d notes for 6 findings", notes)
	}
	// a service a finding names by its port is the service on the host it
	// is reached through, and no object at all without the host
	rdp := id(typeInfra, "name", "198.51.100.7:3389")
	if !related(by, rdp, relConsistsOf, id(typeIPv4, "value", "198.51.100.7")) {
		t.Error("the service a finding names does not consist of its host")
	}
	for _, o := range by {
		if o.Type == typeInfra && (o.Name == "3389/tcp" || o.Name == "53/udp") {
			t.Errorf("a port alone became a service: %+v", o)
		}
		if o.Type == typeNote && strings.Contains(o.Abstract, "3389") && o.Abstract !=
			"Remote access open to the Internet: 198.51.100.7:3389" {
			t.Errorf("the note about the service is called %q", o.Abstract)
		}
	}
	if by[cve].Labels == nil || by[cve].ExternalReferences[0].ExternalID != "CVE-2021-23017" ||
		by[exploit].ExternalReferences[0].URL != "https://attack.mitre.org/techniques/T1190/" ||
		by[exploit].KillChainPhases[0] != (KillChainPhase{KillChainName: "mitre-attack", PhaseName: "initial-access"}) {
		t.Errorf("the vulnerability %+v and the technique %+v", by[cve], by[exploit])
	}
	if web := by[web]; web.FirstSeen != "2026-03-01T10:00:00.000Z" || web.LastSeen != "2026-12-01T10:00:00.000Z" ||
		web.Created != web.FirstSeen || web.Modified != "2026-12-12T18:00:00.000Z" {
		t.Errorf("the service's times: %+v", web)
	}
	// the report gathers every object but the mark, who made it, and itself
	if len(report.ObjectRefs) != len(b.Objects)-3 || report.Name != "Attack surface of Acme Example" ||
		report.Published != "2026-12-12T18:00:00.000Z" || report.Created != "2026-03-01T10:00:00.000Z" {
		t.Errorf("the report gathers %d of %d objects: %+v", len(report.ObjectRefs), len(b.Objects), report)
	}
	if b.Counts()[typeNote] != 6 || len(b.Types()) < 10 {
		t.Errorf("counts %v", b.Counts())
	}

	// the same export again is the same objects
	again, _ := build(t, sampleInput(), Options{})
	one, _ := json.Marshal(b)
	two, _ := json.Marshal(again)
	if !bytes.Equal(one, two) {
		t.Error("the same input gave two bundles")
	}
}

// A technique is written in the kill-chain phases of its own tactics,
// not in the tactic of the step that cites it: a step of one tactic can
// use a technique of another. One whose tactics are not known has no
// phase, and a tactic cited by its ID, by a step with no technique to
// name, adds no attack pattern at all.
func TestTechniquesKeepTheirOwnTactics(t *testing.T) {
	in := Input{Subject: "Acme Example", SubjectType: "Organization", Findings: []export.Finding{
		{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "email",
			Kind: "no_dmarc", Title: "Mail anyone can send", Severity: "high", Asset: "acme.example",
			AssetType: "FQDN", AttackStep: "Mail anyone can send", Tactic: "Initial Access",
			Techniques: []string{"T1566", "T1684.002", "T1078", "T1210"}},
		{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization", Lens: "network",
			Kind: "own_network", Title: "A system in the organization's own network", Severity: "medium",
			Asset: "vpn.acme.example", AssetType: "FQDN", AttackStep: "Foothold to systems",
			Tactic: "Lateral Movement", Techniques: []string{"TA0008", " ta0008 "}}},
		Tactics: map[string][]string{"T1566": {"Initial Access"}, "T1684.002": {"Stealth"},
			"T1078": {"Initial Access", "Persistence", "Privilege Escalation", "Stealth"}}}
	b, _ := build(t, in, Options{})
	phases := map[string]string{}
	for _, o := range b.Objects {
		if o.Type != typeAttackPattern {
			continue
		}
		var names []string
		for _, p := range o.KillChainPhases {
			if p.KillChainName != "mitre-attack" {
				t.Errorf("%s is in the kill chain %q", o.ExternalReferences[0].ExternalID, p.KillChainName)
			}
			names = append(names, p.PhaseName)
		}
		phases[o.ExternalReferences[0].ExternalID] = strings.Join(names, " ")
	}
	want := map[string]string{"T1566": "initial-access", "T1684.002": "stealth",
		"T1078": "initial-access persistence privilege-escalation stealth", "T1210": ""}
	if len(phases) != len(want) {
		t.Errorf("the attack patterns: %v", phases)
	}
	for id, phase := range want {
		if got, ok := phases[id]; !ok || got != phase {
			t.Errorf("%s is in %q, want %q", id, got, phase)
		}
	}
}

// A bundle can hold the assets alone or the findings alone, carry another
// mark or none, and is refused when what it is asked for is not known.
func TestBuildOptions(t *testing.T) {
	assets, _ := build(t, sampleInput(), Options{Include: IncludeAssets})
	if c := assets.Counts(); c[typeNote] != 0 || c[typeVulnerability] != 0 || c[typeDomain] < 2 {
		t.Errorf("assets alone: %v", c)
	}
	findings, by := build(t, sampleInput(), Options{Include: IncludeFindings, TLP: "TLP:CLEAR"})
	if c := findings.Counts(); c[typeNote] != 6 || c[typeCertificate] != 0 || c[typeSoftware] != 1 {
		t.Errorf("findings alone: %v", c)
	}
	if assets.ID == findings.ID {
		t.Error("two bundles of different things share an identifier")
	}
	for _, o := range by {
		if o.Type == typeMarking && (o.ID != tlpIDs[TLPWhite] || o.Name != "TLP:WHITE" || o.Definition["tlp"] != "white") {
			t.Errorf("clear is written as %+v", o)
		}
		if o.Type == typeReport && assetsReport(assets) == o.ID {
			t.Error("the report of the findings alone is the report of the assets alone")
		}
	}
	// amber+strict is the mark the TLP 2.0 extension defines, by its ID
	strict, _ := build(t, sampleInput(), Options{TLP: "TLP:AMBER+STRICT"})
	if m := strict.Objects[0]; m.ID != "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003" ||
		m.Name != "TLP:AMBER+STRICT" || m.Created != "2022-10-01T00:00:00.000Z" || m.DefinitionType != "" ||
		m.Extensions["extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"]["tlp_2_0"] != "amber+strict" ||
		strict.Objects[1].ObjectMarkingRefs[0] != m.ID {
		t.Errorf("amber+strict is written as %+v", m)
	}
	unmarked, _ := build(t, sampleInput(), Options{TLP: "none"})
	for _, o := range unmarked.Objects {
		if o.Type == typeMarking || len(o.ObjectMarkingRefs) != 0 {
			t.Errorf("an unmarked bundle carries a mark: %+v", o)
		}
	}

	// a domain's findings about nothing named are about the domain
	domain := Input{Subject: "acme.example", SubjectType: "FQDN", Findings: []export.Finding{{Lens: "mail",
		Kind: "spoofable", Title: "Mail anyone can send as the domain", Severity: "medium", Count: 1}}}
	b, by := build(t, domain, Options{})
	for _, o := range b.Objects {
		if o.Type == typeNote && (len(o.ObjectRefs) != 1 || by[o.ObjectRefs[0]].Value != "acme.example") {
			t.Errorf("the note is about %v", o.ObjectRefs)
		}
	}
	// nothing held is a bundle with no report
	empty, _ := build(t, Input{Subject: "acme.example", SubjectType: "FQDN"}, Options{})
	if c := empty.Counts(); c[typeReport] != 0 || c[typeIdentity] != 1 {
		t.Errorf("nothing held: %v", c)
	}

	if err := (Options{TLP: "Green", Include: "Findings"}).Check(); err != nil {
		t.Errorf("a mark and a part in another case: %v", err)
	}
	if assets, findings := (Options{Include: "ASSETS"}).Reads(); !assets || findings {
		t.Errorf("the assets alone read assets %v and findings %v", assets, findings)
	}
	if err := (Options{Include: "people"}).Check(); err == nil {
		t.Error("a part that is not one passed the check")
	}
	for name, err := range map[string]error{
		"a mark that is not one": buildError(sampleInput(), Options{TLP: "purple"}),
		"a part that is not one": buildError(sampleInput(), Options{Include: "people"}),
		"a bundle about nothing": buildError(Input{}, Options{}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

func buildError(in Input, opt Options) error {
	_, err := Build(in, opt)
	return err
}

func assetsReport(b Bundle) string {
	for _, o := range b.Objects {
		if o.Type == typeReport {
			return o.ID
		}
	}
	return ""
}

// Something a finding only names becomes the object it reads as, or none.
func TestNamed(t *testing.T) {
	b := &builder{index: map[string]int{}, labels: map[string]string{}, stamp: "2026-12-12T18:00:00.000Z"}
	for written, want := range map[string]string{"198.51.100.10": typeIPv4, "2001:db8::10": typeIPv6,
		"www.acme.example:443": typeInfra, "www.acme.example": typeDomain, "nginx": "", "svc-web": "", "": "",
		"https://www.acme.example/x": ""} {
		if got := typeOf(b.named(written)); got != want {
			t.Errorf("named(%q) is a %q, want %q", written, got, want)
		}
	}
}

// A bundle is written as JSON that reads back, with a web address as it
// was stored, and each object can be given on its own.
func TestWrite(t *testing.T) {
	b, _ := build(t, sampleInput(), Options{})
	var out bytes.Buffer
	if err := b.Write(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"https://www.acme.example/login?next=/a&b=c"`) || strings.Contains(out.String(), `\u0026`) {
		t.Error("a web address was escaped beyond what JSON requires")
	}
	var back Bundle
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || len(back.Objects) != len(b.Objects) {
		t.Errorf("the bundle read back: %d objects, %v", len(back.Objects), err)
	}
	each, err := b.Encoded()
	if err != nil || len(each) != len(b.Objects) {
		t.Fatalf("%d objects encoded, %v", len(each), err)
	}
	for _, raw := range each {
		var o Object
		if err := json.Unmarshal(raw, &o); err != nil || o.ID == "" || bytes.Contains(raw, []byte("\n")) {
			t.Errorf("an object on its own: %s, %v", raw, err)
		}
	}
}

// TestSample writes the sample bundle where AMASS_STIX_SAMPLE names, for a
// validator to read. It does nothing otherwise.
func TestSample(t *testing.T) {
	path := os.Getenv("AMASS_STIX_SAMPLE")
	if path == "" {
		t.Skip("no sample asked for")
	}
	b, _ := build(t, sampleInput(), Options{TLP: os.Getenv("AMASS_STIX_SAMPLE_TLP")})
	var out bytes.Buffer
	if err := b.Write(&out); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
