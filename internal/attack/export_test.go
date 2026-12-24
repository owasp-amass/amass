// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A finding becomes a record for each vulnerability, else for each asset
// with the rest counted, else one record; a rule that reads it gives its
// severity, step, techniques and fix.
func TestExportFindings(t *testing.T) {
	c := Catalog{Rules: []Rule{
		{ID: "exploit", Title: "Exploit the software", Tactic: "Initial Access", Fix: "Update it",
			Techniques: []Technique{{ID: "T1190"}, {ID: "T1210"}},
			Reads:      []Read{{Lens: "vulns", Kinds: []string{"known_exploited"}, Likelihood: High}}},
		{ID: "any-exposure", Title: "Reach a service", Reads: []Read{{Lens: "exposure", Likelihood: Medium}}},
	}}
	r := Report{Root: graph.Asset{ID: "d", Type: "FQDN", Key: "acme.example",
		Content: map[string]any{"name": "acme.example"}},
		Findings: []Finding{
			{Lens: "vulns", Kind: "known_exploited", Targets: []Target{{Name: "Example Server 1.0"}},
				Vulns: []Vuln{{ID: "CVE-2026-0001", Score: 9.8, KEV: true, Software: "Example Server 1.0",
					Where: "vpn.acme.example", Description: "A made-up flaw"}, {ID: "CVE-2026-0002", Software: "Example Server 1.0"}}},
			{Lens: "exposure", Kind: "remote_access", Count: 5, Targets: []Target{
				{Name: "vpn.acme.example", Type: "FQDN", ID: "7"},
				{Name: "3389/tcp", Type: "Service", Via: []Target{{Name: "198.51.100.7", Type: "IPAddress", ID: "9"}}}}},
			{Lens: "contacts", Kind: "people", Count: 3, Detail: "counted, never named"},
		}}
	at := time.Date(2026, 12, 12, 1, 2, 3, 0, time.FixedZone("EST", -5*3600))

	got := r.ExportFindings(c, at)
	if len(got) != 6 {
		t.Fatalf("%d records: %+v", len(got), got)
	}
	for i, rec := range got {
		if rec.Schema != export.FindingSchema || rec.Time != "2026-12-12T06:02:03Z" || rec.Subject != "acme.example" ||
			rec.SubjectType != "FQDN" || rec.Title == "" {
			t.Errorf("record %d: %+v", i, rec)
		}
	}
	if v := got[0]; v.Vulnerability != "CVE-2026-0001" || v.CVSS != 9.8 || !v.KnownExploited ||
		v.Asset != "Example Server 1.0" || v.Via != "vpn.acme.example" || v.Severity != export.SeverityHigh ||
		v.AttackStep != "Exploit the software" || v.Tactic != "Initial Access" || v.Fix != "Update it" ||
		len(v.Techniques) != 2 || v.Techniques[1] != "T1210" || v.Detail != "A made-up flaw" {
		t.Errorf("a vulnerability's record: %+v", v)
	}
	// a CVE beside a known exploited one is not known exploited itself: it
	// keeps its own kind, title and severity
	if v := got[1]; v.Vulnerability != "CVE-2026-0002" || v.KnownExploited || v.Kind != "cve" ||
		v.Title != export.KindTitle("cve") || v.Severity != export.SeverityInfo || v.AttackStep != "" {
		t.Errorf("the second vulnerability: %+v", v)
	}
	if a := got[2]; a.Asset != "vpn.acme.example" || a.AssetID != "7" || a.AssetType != "FQDN" || a.Via != "" ||
		a.Severity != export.SeverityMedium || a.AttackStep != "Reach a service" || a.Count != 0 {
		t.Errorf("an asset's record: %+v", a)
	}
	if a := got[3]; a.Asset != "3389/tcp" || a.Via != "198.51.100.7" || a.AssetID != "" {
		t.Errorf("a service's record: %+v", a)
	}
	// what each rests on is kept beside the record, from the asset it is
	// reached through; one that is not stored is left out
	if e := got[2].Evidence; len(e) != 1 || !slices.Equal(e[0], []string{"7"}) {
		t.Errorf("evidence = %v", e)
	}
	if e := got[3].Evidence; len(e) != 1 || !slices.Equal(e[0], []string{"9"}) {
		t.Errorf("evidence of a service = %v", e)
	}
	if got[0].Evidence != nil || got[5].Evidence != nil {
		t.Errorf("evidence of what is not stored = %v, %v", got[0].Evidence, got[5].Evidence)
	}
	if rest := got[4]; rest.Asset != "" || rest.Count != 3 || rest.Kind != "remote_access" {
		t.Errorf("the assets not named: %+v", rest)
	}
	if p := got[5]; p.Count != 3 || p.Severity != export.SeverityInfo || p.AttackStep != "" || p.Asset != "" ||
		p.Detail != "counted, never named" {
		t.Errorf("a finding no rule reads: %+v", p)
	}
}

// The rules name the techniques they cite, for an export that writes a
// technique as more than its ID.
func TestTechniqueNames(t *testing.T) {
	c := Catalog{Rules: []Rule{
		{ID: "exploit", Techniques: []Technique{{ID: "T1190", Name: "Exploit Public-Facing Application"}, {ID: "T1210"}}},
		{ID: "remote", Techniques: []Technique{{ID: "T1133", Name: "External Remote Services"}}},
	}}
	names := c.TechniqueNames()
	if len(names) != 2 || names["T1190"] != "Exploit Public-Facing Application" ||
		names["T1133"] != "External Remote Services" {
		t.Errorf("technique names: %v", names)
	}
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.TechniqueNames()) == 0 {
		t.Error("the rules name no technique")
	}
}

// A technique's tactics are its own in ATT&CK, not the tactic of the rule
// that cites it: every technique the rules cite has some, a step of one
// tactic can cite a technique of another, and a tactic cited by its ID
// has none.
func TestTechniqueTactics(t *testing.T) {
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	tactics := rules.TechniqueTactics()
	for id := range rules.TechniqueNames() {
		if strings.HasPrefix(id, "TA") != (len(tactics[id]) == 0) {
			t.Errorf("%s has the tactics %v", id, tactics[id])
		}
	}
	for _, rule := range rules.Rules {
		if rule.ID != "mail-anyone-can-send" {
			continue
		}
		var cited []string
		for _, technique := range rule.Techniques {
			cited = append(cited, technique.ID+" in "+strings.Join(tactics[technique.ID], ", "))
		}
		if rule.Tactic != "Initial Access" || strings.Join(cited, "; ") != "T1566 in Initial Access; T1684.002 in "+
			"Stealth; T1684.001 in Stealth" {
			t.Errorf("the rule of forged mail, of %s, cites %v", rule.Tactic, cited)
		}
	}
	made := Catalog{Rules: []Rule{{ID: "made-up", Techniques: []Technique{{ID: "T0000", Name: "A made-up technique"}}}}}
	if got := made.TechniqueTactics(); len(got) != 0 {
		t.Errorf("a technique the table does not list has the tactics %v", got)
	}
}
