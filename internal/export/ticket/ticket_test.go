// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ticket

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export"
)

func findings() []export.Finding {
	remote := func(asset, assetType, via, severity string) export.Finding {
		return export.Finding{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet",
			Severity: severity, Asset: asset, AssetType: assetType, Via: via, AttackStep: "Use a remote service",
			Fix: "Put it behind a gateway", Detail: "Answers on " + asset}
	}
	vuln := func(via string) export.Finding {
		return export.Finding{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability",
			Severity: "high", Asset: "nginx 1.18.0", AssetType: "Product", Via: via, Vulnerability: "cve-2021-23017",
			Detail: "A resolver flaw", Fix: "Update the software"}
	}
	return []export.Finding{
		remote("vpn.acme.example", "FQDN", "", "medium"),
		remote("3389/tcp", "Service", "198.51.100.7", "high"),
		remote("vpn.acme.example", "FQDN", "", "medium"),
		vuln("www.acme.example:443"),
		vuln("portal.acme.example:8443"),
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "high",
			Asset: "Pat Example", AssetType: "Person"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "high", Count: 14},
		{Lens: "mail", Kind: "spoofable", Title: "Mail anyone can send as the domain", Severity: "low"},
	}
}

// There is one ticket for each kind of finding and each vulnerability,
// listing the assets it affects once each and counting those not named;
// its key and what it says of its assets are the same in every export.
func TestTickets(t *testing.T) {
	tickets, all, err := Tickets("Organization", "Acme Example", findings(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tickets) != 3 || len(all) != 4 {
		t.Fatalf("%d tickets at the default severity, of %d rules", len(tickets), len(all))
	}
	remote, vuln, people := tickets[0], tickets[1], tickets[2]
	if remote.Rule != "exposure/remote_access" || remote.Severity != "high" ||
		strings.Join(remote.Assets, " ") != "198.51.100.7:3389" || remote.Detail != "Answers on 3389/tcp" ||
		remote.Summary() != "Remote access open to the Internet (Acme Example)" {
		t.Errorf("the ticket of a kind of finding: %+v, %q", remote, remote.Summary())
	}
	if vuln.Rule != "CVE-2021-23017" || vuln.Detail != "A resolver flaw" ||
		strings.Join(vuln.Assets, "; ") != "nginx 1.18.0 on portal.acme.example:8443; nginx 1.18.0 on www.acme.example:443" ||
		vuln.Summary() != "CVE-2021-23017: Software with a known vulnerability (Acme Example)" ||
		vuln.Affected() != "Affected: 2." {
		t.Errorf("the ticket of a vulnerability: %+v, %q", vuln, vuln.Summary())
	}
	if people.Unnamed != 15 || len(people.Assets) != 0 || people.Affected() != "Affected: 15, not named." ||
		strings.Contains(strings.Join(people.Paragraphs(), " "), "Pat") {
		t.Errorf("the ticket of findings that name nobody: %+v", people)
	}
	for _, tk := range tickets {
		if !strings.HasPrefix(tk.Key, KeyPrefix) || len(tk.Key) != len(KeyPrefix)+16 || !all[tk.Key] ||
			tk.Key != Key("Organization", "ACME example", tk.Rule) || !strings.Contains(tk.Closing(), tk.Key) {
			t.Errorf("the key of %s: %q", tk.Rule, tk.Key)
		}
	}
	// a ticket says whether Amass closes it
	if c := vuln.Closing(); !strings.Contains(c, "does not close") || strings.Contains(c, "closes this ticket") {
		t.Errorf("a ticket Amass does not close: %q", c)
	}
	closing := vuln
	closing.Closes = true
	if c := closing.Closing(); !strings.Contains(c, "closes this ticket when it no longer reports them") ||
		!strings.HasSuffix(c, "Key: "+vuln.Key) {
		t.Errorf("a ticket Amass closes: %q", c)
	}
	if p := vuln.Paragraphs(); len(p) != 4 || p[0] != "OWASP Amass reports this for Acme Example. Severity: high." ||
		p[1] != "A resolver flaw" || p[2] != "Fix: Update the software" || p[3] != "Affected: 2." {
		t.Errorf("what the ticket says: %q", p)
	}

	// every severity: the kind's ticket lists the asset below the floor
	// too, once, and has no one detail
	every, _, err := Tickets("Organization", "Acme Example", findings(), "INFO")
	if err != nil || len(every) != 4 || every[3].Rule != "mail/spoofable" || every[3].Unnamed != 1 {
		t.Fatalf("every ticket: %d, %v", len(every), err)
	}
	if r := every[0]; strings.Join(r.Assets, " ") != "198.51.100.7:3389 vpn.acme.example" || r.Detail != "" ||
		r.Severity != "high" || r.Key != remote.Key || r.State() == remote.State() ||
		r.Changed() != "OWASP Amass: the affected assets changed. Affected: 2." {
		t.Errorf("the ticket with every asset: %+v", r)
	}
	again, _, _ := Tickets("Organization", "Acme Example", findings(), "")
	if again[0].State() != remote.State() || Key("Organization", "Acme Holdings", remote.Rule) == remote.Key {
		t.Error("a state or a key is not what it was, or is another subject's")
	}
	if _, _, err := Tickets("Organization", "Acme Example", findings(), "urgent"); err == nil {
		t.Error("a severity that is not one was accepted")
	}

	// a long list is cut, and says by how much
	long := Ticket{Assets: make([]string, 250)}
	if l := long.Listed(); len(l) != 201 || l[200] != "and 50 more" || len(remote.Listed()) != 1 {
		t.Errorf("a long list: %d lines", len(long.Listed()))
	}
	if s := (Ticket{Title: strings.Repeat("é ", 300), Subject: "Acme Example"}).Summary(); len(s) > 250 ||
		strings.ContainsRune(s, '�') {
		t.Errorf("a long summary: %d bytes", len(s))
	}
}

// A ticket carries the tactic of its attack step and the techniques its
// findings open up, each once, in order.
func TestTicketTechniques(t *testing.T) {
	step := func(asset string, techniques ...string) export.Finding {
		return export.Finding{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet",
			Severity: "high", Asset: asset, AssetType: "FQDN", Tactic: "Initial Access", Techniques: techniques}
	}
	tickets, _, err := Tickets("FQDN", "acme.example", []export.Finding{step("vpn.acme.example", "T1133"),
		step("rdp.acme.example", "T1133", "T1021.001"),
		{Lens: "mail", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "high", Asset: "acme.example", AssetType: "FQDN"}}, "")
	if err != nil || len(tickets) != 2 {
		t.Fatalf("%d tickets, %v", len(tickets), err)
	}
	if tickets[0].Tactic != "Initial Access" || strings.Join(tickets[0].Techniques, " ") != "T1021.001 T1133" ||
		tickets[1].Tactic != "" || len(tickets[1].Techniques) != 0 {
		t.Errorf("the techniques: %+v, %+v", tickets[0], tickets[1])
	}
}
