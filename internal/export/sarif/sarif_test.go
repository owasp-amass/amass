// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

func sampleFindings() []export.Finding {
	f := func(lens, kind, title, severity, asset, assetType, via string) export.Finding {
		return export.Finding{Schema: export.FindingSchema, Subject: "Acme Example", SubjectType: "Organization",
			Lens: lens, Kind: kind, Title: title, Severity: severity, Asset: asset, AssetType: assetType, Via: via}
	}
	vuln := f("vulns", "known_vulnerability", "Software with a known vulnerability", "high", "nginx 1.18.0", "Product",
		"www.acme.example:443")
	vuln.Vulnerability, vuln.CVSS, vuln.KnownExploited, vuln.Detail = "CVE-2021-23017", 7.7, true, "A resolver flaw"
	vuln.AttackStep, vuln.Tactic, vuln.Techniques, vuln.Fix = "Exploit a public service", "Initial Access",
		[]string{"T1190"}, "Update the software."
	again := vuln
	again.Via = "portal.acme.example:8443"
	unscored := f("vulns", "known_vulnerability", "Software with a known vulnerability", "medium", "Example Server 1.0",
		"Product", "")
	unscored.Vulnerability = "CVE-2026-0002"
	remote := f("exposure", "remote_access", "Remote access open to the Internet", "medium", "vpn.acme.example", "FQDN", "")
	remote.AttackStep, remote.Tactic, remote.Techniques, remote.Fix = "Use a remote service", "Initial Access",
		[]string{"T1133", "T1190"}, "Put it behind a gateway"
	remote.Detail = "A VPN portal answers"
	rdp := f("exposure", "remote_access", "Remote access open to the Internet", "medium", "3389/tcp", "Service",
		"198.51.100.7")
	page := f("exposure", "login_page", "A login page open to the Internet", "low",
		"https://www.acme.example/login?next=/a&b=c", "URL", "")
	person := f("people", "named_staff", "Staff named in public records", "info", "Pat Example", "Person", "")
	other := f("people", "named_staff", "Staff named in public records", "info", "Sam Example", "Person", "")
	counted := f("people", "named_staff", "Staff named in public records", "info", "", "", "")
	counted.Count = 14
	return []export.Finding{vuln, again, unscored, remote, rdp, page, person, other, counted}
}

func sampleLog() Log {
	return Build(sampleFindings(), Options{Subject: "Acme Example", SubjectType: "Organization",
		At: time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC), ToolVersion: "v5.1.3"})
}

// A log holds one result for each finding and one rule for each kind of
// finding and each vulnerability; a result names its asset, is where the
// asset is, and carries a fingerprint that is its own and the same in
// every export. A person is not named, and no severity is made up.
func TestBuild(t *testing.T) {
	log := sampleLog()
	if log.Version != "2.1.0" || log.Schema == "" || len(log.Runs) != 1 || log.Results() != 9 {
		t.Fatalf("the log: version %q, %d runs, %d results", log.Version, len(log.Runs), log.Results())
	}
	run := log.Runs[0]
	if d := run.Tool.Driver; d.Name != "OWASP Amass" || d.Version != "v5.1.3" || len(d.Rules) != 5 {
		t.Errorf("the tool: %q %q, %d rules", d.Name, d.Version, len(d.Rules))
	}
	if run.Automation.ID != "amass/Acme%20Example/" || run.Invocations[0].EndTimeUTC != "2026-12-12T18:00:00Z" ||
		!run.Invocations[0].ExecutionSuccessful {
		t.Errorf("the run: %+v %+v", run.Automation, run.Invocations)
	}
	rules := map[string]Rule{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = r
	}
	cve := rules["CVE-2021-23017"]
	if cve.Properties["security-severity"] != "7.7" || cve.Default.Level != "error" ||
		!strings.HasPrefix(cve.HelpURI, "https://") || !strings.HasSuffix(cve.HelpURI, "?id=CVE-2021-23017") ||
		cve.Help.Text != "Update the software." ||
		!strings.Contains(cve.FullDescription.Text, "A resolver flaw. It is known to be exploited. Attack step: "+
			"Exploit a public service (Initial Access; T1190). Fix: Update the software.") ||
		!strings.Contains(strings.Join(cve.Properties["tags"].([]string), " "), "known-exploited") {
		t.Errorf("the vulnerability's rule: %+v", cve)
	}
	for id, r := range rules {
		if _, scored := r.Properties["security-severity"]; scored && id != "CVE-2021-23017" {
			t.Errorf("%s has a severity nobody scored: %v", id, r.Properties)
		}
	}
	remote := rules["exposure/remote_access"]
	if remote.ShortDescription.Text != "Remote access open to the Internet" || remote.Default.Level != "warning" ||
		strings.Join(remote.Properties["tags"].([]string), " ") != "security attack-surface exposure initial-access T1133 T1190" {
		t.Errorf("the rule of a kind of finding: %+v %v", remote, remote.Properties)
	}

	uri := func(r Result) string {
		if len(r.Locations) == 0 || r.Locations[0].Physical == nil {
			return ""
		}
		return r.Locations[0].Physical.Artifact.URI
	}
	want := []struct{ rule, level, message, uri, name string }{
		{"CVE-2021-23017", "error", "CVE-2021-23017 in nginx 1.18.0 on www.acme.example:443. A resolver flaw.",
			"tcp://www.acme.example:443", "nginx 1.18.0"},
		{"CVE-2021-23017", "error", "CVE-2021-23017 in nginx 1.18.0 on portal.acme.example:8443. A resolver flaw.",
			"tcp://portal.acme.example:8443", "nginx 1.18.0"},
		{"CVE-2026-0002", "warning", "CVE-2026-0002 in Example Server 1.0", "Example%20Server%201.0", "Example Server 1.0"},
		{"exposure/remote_access", "warning", "Remote access open to the Internet: vpn.acme.example. A VPN portal answers.",
			"vpn.acme.example", "vpn.acme.example"},
		{"exposure/remote_access", "warning", "Remote access open to the Internet: 198.51.100.7:3389",
			"tcp://198.51.100.7:3389", "198.51.100.7:3389"},
		{"exposure/login_page", "note", "A login page open to the Internet: https://www.acme.example/login?next=/a&b=c",
			"https://www.acme.example/login?next=/a&b=c", "https://www.acme.example/login?next=/a&b=c"},
		{"people/named_staff", "note", "Staff named in public records", "", ""},
		{"people/named_staff", "note", "Staff named in public records", "", ""},
		{"people/named_staff", "note", "Staff named in public records (14)", "", ""},
	}
	prints := map[string]bool{}
	for i, r := range run.Results {
		w := want[i]
		name := ""
		if len(r.Locations) == 1 && len(r.Locations[0].Logical) == 1 {
			name = r.Locations[0].Logical[0].Name
		}
		if r.RuleID != w.rule || r.Level != w.level || r.Message.Text != w.message || uri(r) != w.uri || name != w.name {
			t.Errorf("result %d: %s %s %q at %q named %q", i, r.RuleID, r.Level, r.Message.Text, uri(r), name)
		}
		if _, ok := rules[r.RuleID]; !ok {
			t.Errorf("result %d is a case of %s, which is no rule", i, r.RuleID)
		}
		fp := r.Fingerprints[Fingerprint]
		if len(fp) != 64 || prints[fp] {
			t.Errorf("result %d: fingerprint %q is short or another result's", i, fp)
		}
		prints[fp] = true
	}
	if q := run.Results[0].Locations[0].Logical[0]; q.FullyQualifiedName != "www.acme.example:443/nginx 1.18.0" ||
		q.Kind != "resource" {
		t.Errorf("software is named %+v", q)
	}
	if p := run.Results[0].Properties; p["severity"] != "high" || p["cvss"] != 7.7 || p["known_exploited"] != true ||
		p["via"] != "www.acme.example:443" || p["asset"] != "nginx 1.18.0" {
		t.Errorf("properties: %v", p)
	}

	var out bytes.Buffer
	if err := log.Write(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Pat Example") || strings.Contains(out.String(), "Sam Example") {
		t.Error("a person is named")
	}
	if !strings.Contains(out.String(), `"https://www.acme.example/login?next=/a&b=c"`) {
		t.Error("a web address was escaped beyond what JSON requires")
	}
	var back Log
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || back.Results() != 9 {
		t.Errorf("the log read back: %d results, %v", back.Results(), err)
	}

	// the same findings again have the same fingerprints; another
	// subject's do not
	again := sampleLog()
	other := Build(sampleFindings(), Options{Subject: "Acme Holdings", SubjectType: "Organization"})
	for i := range run.Results {
		if again.Runs[0].Results[i].Fingerprints[Fingerprint] != run.Results[i].Fingerprints[Fingerprint] {
			t.Errorf("result %d has another fingerprint in a second export", i)
		}
		if other.Runs[0].Results[i].Fingerprints[Fingerprint] == run.Results[i].Fingerprints[Fingerprint] {
			t.Errorf("result %d has the fingerprint of another subject's", i)
		}
	}
}

// A log of nothing is still a log: its rules and results are empty lists,
// which a tool reads, not nulls.
func TestBuildNothing(t *testing.T) {
	var out bytes.Buffer
	if err := Build(nil, Options{}).Write(&out); err != nil {
		t.Fatal(err)
	}
	compact := strings.Join(strings.Fields(out.String()), "")
	if !strings.Contains(compact, `"results":[]`) || !strings.Contains(compact, `"rules":[]`) ||
		strings.Contains(compact, "automationDetails") {
		t.Errorf("a log of nothing: %s", out.String())
	}
}

// An asset is written as a URI reference, or not at all.
func TestAssetURI(t *testing.T) {
	for _, c := range []struct{ kind, written, want string }{
		{"name", "WWW.Acme.Example.", "www.acme.example"},
		{"address", "198.51.100.7", "198.51.100.7"},
		{"address", "2001:db8::10", "//[2001:db8::10]"},
		{"network", "203.0.113.0/24", "203.0.113.0/24"},
		{"network", "2001:db8::/32", ""},
		{"service", "www.acme.example:443", "tcp://www.acme.example:443"},
		{"service", "www.acme.example:udp:53", "udp://www.acme.example:53"},
		{"service", "[2001:db8::10]:443", "tcp://[2001:db8::10]:443"},
		{"service", "3389/tcp", ""},
		{"url", "https://www.acme.example/a b", "https://www.acme.example/a%20b"},
		{"url", "not a url", ""},
		{"bucket", "acme-backups", "acme-backups"},
		{"software", "nginx 1.18.0", "nginx%201.18.0"},
		{"software", "a:b", ""},
		{"organization", "Acme Example", ""},
	} {
		if got := assetURI(c.kind, c.written); got != c.want {
			t.Errorf("assetURI(%s, %q) = %q, want %q", c.kind, c.written, got, c.want)
		}
	}
}

// TestSample writes the sample log where AMASS_SARIF_SAMPLE names, for a
// schema validator to read. It does nothing otherwise.
func TestSample(t *testing.T) {
	path := os.Getenv("AMASS_SARIF_SAMPLE")
	if path == "" {
		t.Skip("no sample asked for")
	}
	var out bytes.Buffer
	if err := sampleLog().Write(&out); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
