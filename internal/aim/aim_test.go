// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// A list holds every kind of target, a Burp scope and a ZAP context
// names and addresses, an Nmap file services and nothing asked for, and
// targets are written as nothing else.
func TestCheckKinds(t *testing.T) {
	for _, ok := range [][2]string{{List, ""}, {List, "names,addresses,networks,urls,services"}, {Nmap, ""},
		{Burp, ""}, {Burp, "names,addresses"}, {ZAP, "addresses"}} {
		if err := CheckKinds(ok[0], ok[1]); err != nil {
			t.Errorf("%s of %q: %v", ok[0], ok[1], err)
		}
	}
	for refused, want := range map[[2]string]string{
		{List, "people"}:   "a target list holds",
		{Nmap, "services"}: "an Nmap file holds services",
		{Burp, "services"}: "a Burp scope and a ZAP context hold",
		{ZAP, "networks"}:  "a Burp scope and a ZAP context hold",
		{"pdf", ""}:        "targets are written as list, nmap, burp, zap",
		{"", ""}:           "targets are written as",
	} {
		if err := CheckKinds(refused[0], refused[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s of %q: %v", refused[0], refused[1], err)
		}
	}
	if len(Formats()) != 4 || Formats()[0] != List {
		t.Errorf("the formats: %v", Formats())
	}
}

// No path is no scope; a file that cannot be read is an error and no
// scope; and an engagement outside its dates is an error with its scope.
func TestReadScope(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	if s, err := ReadScope("", now); s != nil || err != nil {
		t.Errorf("no path: %v, %v", s, err)
	}
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if s, err := ReadScope(path, now); s != nil || err == nil {
		t.Errorf("a file that is not there: %v, %v", s, err)
	}
	text := "name: Q1 external test\nfrom: 2026-01-01\nuntil: 2026-03-31\nin:\n  - owasp.org\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := ReadScope(path, now); err != nil || s == nil || s.Name != "Q1 external test" {
		t.Errorf("the scope: %v, %v", s, err)
	}
	if s, err := ReadScope(path, now.AddDate(1, 0, 0)); err == nil || s == nil ||
		!strings.Contains(err.Error(), "the engagement Q1 external test") {
		t.Errorf("a year after the engagement: %v, %v", s, err)
	}
}

// A finding about a host the scope puts out or does not list is left
// out and counted by its reason; one about no host is kept. What was
// left out is written a reason once.
func TestInScope(t *testing.T) {
	scope, err := engagement.Parse([]byte("in:\n  - \"*.acme.example\"\nout:\n  - vpn.acme.example\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	findings := []export.Finding{
		{Lens: "email", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "high", Asset: "www.acme.example",
			AssetType: "FQDN"},
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
			Asset: "vpn.acme.example", AssetType: "FQDN"},
		{Lens: "lookalikes", Kind: "lookalike", Title: "A look-alike domain", Severity: "medium",
			Asset: "acrne.example", AssetType: "FQDN"},
		{Lens: "people", Kind: "staff", Title: "Staff named in public", Severity: "info", Count: 40},
	}
	named := export.Identify("Organization", "Acme Example", findings)
	judge := targets.NewJudge(inventory.Held{}, targets.Options{Scope: scope})
	kept, called, left := inScope(findings, named, judge)
	if len(kept) != 2 || len(called) != 2 || kept[0].Asset != "www.acme.example" || kept[1].Count != 40 ||
		len(left) != 2 || left[0] != (targets.Left{Reason: targets.LeftOut, Count: 1}) ||
		left[1] != (targets.Left{Reason: targets.LeftUnlisted, Count: 1}) {
		t.Errorf("kept %+v, left out %+v", kept, left)
	}
	if kept, _, left := inScope(findings, named, targets.NewJudge(inventory.Held{}, targets.Options{})); len(kept) != 4 ||
		len(left) != 0 {
		t.Errorf("no scope: kept %d, left out %+v", len(kept), left)
	}

	both := addLeft([]targets.Left{{Reason: targets.LeftOut, Count: 2}, {Reason: targets.LeftProvider, Count: 1}}, left)
	if len(both) != 3 || both[0].Count != 3 || both[1].Count != 1 || both[2].Reason != targets.LeftUnlisted {
		t.Errorf("what was left out, a reason once: %+v", both)
	}
	said := leftOut(both, "4 with no address to list them under")
	if len(said) != 4 || said[0] != "3 "+targets.LeftOut || said[3] != "4 with no address to list them under" {
		t.Errorf("what was left out, as it is said: %v", said)
	}
	if unwritten(0, "x") != nil || len(unwritten(2, "Burp has no rule for")) != 1 ||
		!strings.Contains(unwritten(2, "Burp has no rule for")[0], "2 out entries of the scope") {
		t.Errorf("what a tool cannot be told: %v", unwritten(2, "Burp has no rule for"))
	}
}

// A list holding a provider's addresses says they are not the subject's to
// have scanned, and how to leave them out.
func TestProviderNote(t *testing.T) {
	n := providerNote(2, "owasp.org")
	for _, want := range []string{"2 of the addresses", "not to owasp.org", "permission", "held_only leaves them out"} {
		if !strings.Contains(n, want) {
			t.Errorf("note lacks %q: %s", want, n)
		}
	}
}
