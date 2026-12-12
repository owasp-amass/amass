// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/vuln"
)

// The catalog loads, with its twenty rules numbered in order.
func TestCatalogLoads(t *testing.T) {
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 20 {
		t.Fatalf("%d rules", len(c.Rules))
	}
	for i, r := range c.Rules {
		if r.Number != i+1 {
			t.Errorf("rule %s is number %d at place %d", r.ID, r.Number, i+1)
		}
	}
}

// A rule that reads a kind its lens does not give, moves to an unknown
// state or names no ATT&CK technique is refused.
func TestValidateRefusesBadRules(t *testing.T) {
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	broken := func(change func(r *Rule)) Catalog {
		d := c
		d.Rules = slices.Clone(c.Rules)
		r := d.Rules[0]
		r.Reads = slices.Clone(r.Reads)
		change(&r)
		d.Rules[0] = r
		return d
	}
	for name, d := range map[string]Catalog{
		"unknown kind":   broken(func(r *Rule) { r.Reads = []Read{{Lens: "dangling", Kinds: []string{"nope"}, Likelihood: High}} }),
		"unknown lens":   broken(func(r *Rule) { r.Reads = []Read{{Lens: "nope", Kinds: []string{"x"}, Likelihood: High}} }),
		"unknown state":  broken(func(r *Rule) { r.LeadsTo = "nowhere" }),
		"bad technique":  broken(func(r *Rule) { r.Techniques = []Technique{{ID: "X1", Name: "x"}} }),
		"way in needing": broken(func(r *Rule) { r.NeedsAll = []string{"recon"} }),
		"no examples":    broken(func(r *Rule) { r.Plain = "something happens" }),
	} {
		if err := validate(d); err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

// fixtureFindings are what the lenses of a small organization might find.
func fixtureFindings() []Finding {
	return []Finding{
		{Lens: "email", Kind: "no_dmarc", Targets: []Target{{Type: "FQDN", Name: "acme.example"}}},
		{Lens: "contacts", Kind: kindPeople, Count: 40},
		{Lens: "exposure", Kind: "webmail", Count: 1, Targets: []Target{{Name: "mail.acme.example"}}},
		{Lens: "exposure", Kind: "leaked_credentials", Count: 2, Targets: []Target{{Name: "https://www.acme.example/app.js"}}},
		{Lens: "exposure", Kind: "public_bucket", Count: 1, Targets: []Target{{Name: "acme-files"}}},
		{Lens: "vulnerable", Kind: kindKnownExploited, Targets: []Target{{Name: "vpn.acme.example"}}},
		{Lens: "network", Kind: kindOwnNetwork, Targets: []Target{{Type: "FQDN", Name: "vpn.acme.example"}}},
		{Lens: "domains", Kind: "zone_transfer", Targets: []Target{{Type: "FQDN", Name: "acme.example"}}},
	}
}

// The findings chain into paths from a way in to an outcome: spoofed mail
// reaching the people (counted, not named), leaked credentials meeting an
// exposed login, an open bucket, and a vulnerable system inside the
// organization's own network. The most likely come first, and a way in
// that reaches no outcome is still listed.
func TestChain(t *testing.T) {
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	steps, paths, fixes := Chain(c, fixtureFindings())
	byRule := map[string]int{}
	for i, s := range steps {
		byRule[s.Rule] = i
	}
	summaries := map[string]Path{}
	for _, p := range paths {
		var rules []string
		for _, i := range p.Steps {
			rules = append(rules, steps[i].Rule)
		}
		summaries[strings.Join(rules, ">")] = p
		// a path never repeats a step, and each step's needs are met by the
		// steps before it
		have := map[string]bool{}
		for k, i := range p.Steps {
			if slices.Index(p.Steps, i) != k {
				t.Errorf("%s repeats a step", p.ID)
			}
			r := c.Rules[steps[i].Number-1]
			for _, s := range r.NeedsAll {
				if !have[s] {
					t.Errorf("%s: %s needs %s before it", p.ID, r.ID, s)
				}
			}
			if len(r.NeedsAny) > 0 && !slices.ContainsFunc(r.NeedsAny, func(s string) bool { return have[s] }) {
				t.Errorf("%s: %s needs one of %v before it", p.ID, r.ID, r.NeedsAny)
			}
			have[steps[i].LeadsTo] = true
		}
	}

	for _, want := range []string{
		"mail-anyone-can-send>phishing-the-people",
		"open-bucket",
		"known-vulnerable-software>foothold-to-systems",
		"dns-tells-too-much",
	} {
		if _, ok := summaries[want]; !ok {
			t.Errorf("no path %s in %v", want, keys(summaries))
		}
	}
	found := false
	for k := range summaries {
		if strings.Contains(k, "credentials-meet-a-login") && strings.Contains(k, "leaked-credentials") &&
			strings.Contains(k, "exposed-management-and-logins") {
			found = true
		}
	}
	if !found {
		t.Errorf("leaked credentials never met the exposed login: %v", keys(summaries))
	}

	if p := summaries["mail-anyone-can-send>phishing-the-people"]; !p.Complete || p.Outcome != "people" ||
		p.Likelihood != High {
		t.Errorf("phishing path = %+v", p)
	}
	if s := steps[byRule["phishing-the-people"]]; !strings.Contains(s.Plain, "40 people and mailboxes") ||
		len(s.Targets) != 0 {
		t.Errorf("people step = %+v", s)
	}
	if p := summaries["dns-tells-too-much"]; p.Complete || p.Ends != "recon" {
		t.Errorf("a way in to no outcome = %+v", p)
	}
	if paths[0].Likelihood != High {
		t.Errorf("the first path is %s", paths[0].Likelihood)
	}
	for i := 1; i < len(paths); i++ {
		if likelihoodRank[paths[i].Likelihood] > likelihoodRank[paths[i-1].Likelihood] {
			t.Errorf("%s is ranked below a less likely path", paths[i].ID)
		}
	}
	if len(fixes) == 0 || fixes[0].Paths < fixes[len(fixes)-1].Paths {
		t.Errorf("fixes = %+v", fixes)
	}
}

func keys(m map[string]Path) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// No findings, no paths.
func TestChainWithoutFindings(t *testing.T) {
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	if _, paths, fixes := Chain(c, nil); len(paths) != 0 || len(fixes) != 0 {
		t.Errorf("paths = %v, fixes = %v", paths, fixes)
	}
}

func TestEndpointHost(t *testing.T) {
	for in, want := range map[string]string{
		"vpn.acme.example":                   "vpn.acme.example",
		"VPN.acme.example:443":               "vpn.acme.example",
		"https://www.acme.example/login?x=1": "www.acme.example",
		"192.0.2.10:8443":                    "192.0.2.10",
		"[2001:db8::1]:443":                  "2001:db8::1",
		"2001:db8::1":                        "2001:db8::1",
	} {
		if got := endpointHost(in); got != want {
			t.Errorf("endpointHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// docs/ai/ATTACK_RULES.md is generated from the catalog. Regenerate it with
// AMASS_UPDATE_ATTACK_DOC=1 go test -run TestRulesDocIsCurrent ./internal/attack/.
func TestRulesDocIsCurrent(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "ai", "ATTACK_RULES.md")
	want := RulesMarkdown()
	if os.Getenv("AMASS_UPDATE_ATTACK_DOC") != "" {
		if err := os.WriteFile(path, []byte(want), 0644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Error("docs/ai/ATTACK_RULES.md is out of date; regenerate it with AMASS_UPDATE_ATTACK_DOC=1 go test " +
			"-run TestRulesDocIsCurrent ./internal/attack/")
	}
}

// Vulnerable software on a stored service is drawn as its product, reached
// through the host and the service, and named with where it runs.
func TestSoftwareTarget(t *testing.T) {
	s := lens.VulnerableSoftware{Product: "nginx", Version: "1.18.0",
		CVEs: []vuln.Match{{CVE: "CVE-2099-0001"}, {CVE: "CVE-2099-0002", KEV: true}}}
	got := softwareTarget(s, lens.VulnerableService{Endpoint: "www.acme.example:443", ServiceID: "svc-1",
		ProductID: "prod-1"})
	if got.Type != "Product" || got.ID != "prod-1" || got.Name != "nginx 1.18.0 · 2 CVEs, 1 known exploited" {
		t.Errorf("target = %+v", got)
	}
	if len(got.Via) != 2 || got.Via[0].Name != "www.acme.example" || got.Via[1].Type != "Service" ||
		got.Via[1].ID != "svc-1" || got.Via[1].Name != "www.acme.example:443" {
		t.Errorf("via = %+v", got.Via)
	}
	if w := got.Where(); w != "nginx 1.18.0 · 2 CVEs, 1 known exploited on www.acme.example:443" {
		t.Errorf("where = %q", w)
	}
	if w := (Target{Name: "acme.example"}).Where(); w != "acme.example" {
		t.Errorf("where = %q", w)
	}
}

// The vulnerabilities stored in the database become findings of their own,
// one for each asset they are on, reached through the host and the service.
func TestStoredFindings(t *testing.T) {
	got := storedFindings([]lens.StoredVulnerability{
		{ID: "CVE-2099-0003", KEV: true, Score: 8.1, Severity: "HIGH", AssetID: "prod-1", AssetType: "Product",
			Asset: "nginx", Endpoint: "www.acme.example:443", ServiceID: "svc-1", Source: "scanner"},
		{ID: "EXAMPLE-2026-0002", AssetID: "prod-1", AssetType: "Product", Asset: "nginx",
			Endpoint: "www.acme.example:443", ServiceID: "svc-1"},
		{ID: "EXAMPLE-2026-0001", AssetID: "svc-2", AssetType: "Service", Asset: "svc-2",
			Endpoint: "mail.acme.example:25", ServiceID: "svc-2"},
	})
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	prod, svc := got[0], got[1]
	if prod.Kind != kindKnownExploited || len(prod.Vulns) != 2 || !prod.Vulns[0].Stored ||
		prod.Targets[0].ID != "prod-1" || len(prod.Targets[0].Via) != 2 || prod.Targets[0].Via[1].ID != "svc-1" {
		t.Errorf("on the product = %+v", prod)
	}
	if svc.Kind != kindCVE || svc.Targets[0].Type != "Service" || svc.Targets[0].ID != "svc-2" ||
		len(svc.Targets[0].Via) != 1 || svc.Targets[0].Via[0].Name != "mail.acme.example" {
		t.Errorf("on the service = %+v", svc)
	}
	if l := VulnLine(prod.Vulns[0]); l != "CVE-2099-0003 (8.1 HIGH), known exploited on www.acme.example:443; "+
		"stored in the database by scanner" {
		t.Errorf("line = %q", l)
	}

	// a step gathers its findings' vulnerabilities, known exploited first
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	steps, _, _ := Chain(c, append(got, Finding{Lens: "vulnerable", Kind: kindCVE,
		Vulns: []Vuln{{ID: "CVE-2099-0009", Score: 9.9}}}))
	for _, st := range steps {
		if st.Rule != "known-vulnerable-software" {
			continue
		}
		if len(st.Vulns) != 4 || st.Vulns[0].ID != "CVE-2099-0003" || st.Vulns[1].ID != "CVE-2099-0009" {
			t.Errorf("step vulns = %+v", st.Vulns)
		}
		return
	}
	t.Errorf("no known-vulnerable-software step in %+v", steps)
}
