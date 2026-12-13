// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bloodhound

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

var seen0 = time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)

func item(t *testing.T, kind inventory.Kind, label string, addresses ...string) inventory.Item {
	t.Helper()
	key, ok := inventory.Key(kind, label)
	if !ok {
		t.Fatalf("%s %q has no key", kind, label)
	}
	return inventory.Item{Kind: kind, Key: key, Label: label, Addresses: addresses, LastSeen: seen0, ID: "id-" + key}
}

func input(t *testing.T) Input {
	t.Helper()
	provider := item(t, inventory.Address, "203.0.113.9")
	provider.Derived = true
	held := inventory.Held{Items: []inventory.Item{
		item(t, inventory.Name, "www.acme.example", "203.0.113.9"),
		item(t, inventory.Name, "vpn.acme.example", "192.0.2.10", "2001:db8::1"),
		item(t, inventory.Address, "192.0.2.10"),
		item(t, inventory.Address, "198.51.100.7"),
		item(t, inventory.Address, "2001:db8::1"),
		provider,
		item(t, inventory.Network, "192.0.2.0/24"),
		item(t, inventory.Network, "192.0.2.0/28"),
		item(t, inventory.ASN, "AS64500"),
		item(t, inventory.Service, "www.acme.example:443"),
		item(t, inventory.Service, "192.0.2.10:3389"),
		item(t, inventory.Service, "[2001:db8::1]:443"),
		item(t, inventory.Organization, "Acme Example"),
		item(t, inventory.Account, "123456789012"),
	}}
	origins := map[string]string{"192.0.2.0/24": "64500", "192.0.2.0/28": "64500", "203.0.113.9": "64496",
		"198.51.100.7": "64500"}
	list, err := targets.Build(held, targets.Options{Include: "names,addresses,networks,services", Origins: origins})
	if err != nil {
		t.Fatal(err)
	}
	findings := []export.Finding{
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
			Asset: "3389/tcp", AssetType: "Service", Via: "192.0.2.10", Tactic: "Initial Access",
			Techniques: []string{"T1133"}, AttackStep: "Exposed remote access", Fix: "Put it behind a gateway."},
		{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
			Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "CVE-2021-23017",
			CVSS: 7.7, KnownExploited: true, Software: "nginx 1.18.0"},
		{Lens: "email", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "high", Asset: "mail.acme.example",
			AssetType: "FQDN"},
		{Lens: "exposure", Kind: "web_admin", Title: "A management page", Severity: "low", Asset: "[2001:db8::1]:443",
			AssetType: "Service"},
		{Lens: "people", Kind: "staff", Title: "Staff named in public", Severity: "info", Asset: "A Person",
			AssetType: "Person"},
		{Lens: "people", Kind: "staff", Title: "Staff named in public", Severity: "info", Count: 40},
	}
	return Input{Subject: "Acme Example", SubjectType: "Organization", At: time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC),
		Held: held, List: list, Origins: origins, Findings: findings,
		Named: export.Identify("Organization", "Acme Example", findings)}
}

func build(t *testing.T, opt Options) Graph {
	t.Helper()
	g, err := Build(input(t), opt)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// named gives the node of a kind called name, and whether there is one.
func named(g Graph, kind, name string) (Node, bool) {
	for _, n := range g.Nodes {
		if n.Kinds[0] == kind && n.Properties["name"] == name {
			return n, true
		}
	}
	return Node{}, false
}

// edges lists the edges of a kind as "start name > end name", in order.
func edges(g Graph, kind string) string {
	names := map[string]string{}
	for _, n := range g.Nodes {
		names[n.ID] = n.Properties["name"].(string)
	}
	var out []string
	for _, e := range g.Edges {
		if e.Kind == kind {
			out = append(out, names[e.Start.Value]+" > "+names[e.End.Value])
		}
	}
	return strings.Join(out, "; ")
}

func has(g Graph, kind, from, to string) bool {
	return strings.Contains("; "+edges(g, kind)+"; ", "; "+from+" > "+to+"; ")
}

// The graph holds the subject, what it holds and how that connects, and
// each finding on the asset it is about; no person is a node.
func TestBuild(t *testing.T) {
	g := build(t, Options{})
	for kind, want := range map[string]int{KindSubject: 1, KindName: 3, KindAddress: 4, KindNetwork: 2, KindSystem: 2,
		KindService: 3, KindFinding: 6} {
		if got := g.Count(kind); got != want {
			t.Errorf("%d nodes of %s, want %d", got, kind, want)
		}
	}
	for _, c := range [][3]string{
		{EdgeHolds, "Acme Example", "vpn.acme.example"},
		{EdgeHolds, "Acme Example", "192.0.2.10"},
		{EdgeHolds, "Acme Example", "192.0.2.0/24"},
		{EdgeHolds, "Acme Example", "AS64500"},
		{EdgeResolvesTo, "www.acme.example", "203.0.113.9"},
		{EdgeResolvesTo, "vpn.acme.example", "2001:db8::1"},
		// the most specific network, or else the system that announces it
		{EdgeInNetwork, "192.0.2.10", "192.0.2.0/28"},
		{EdgeAnnouncedBy, "192.0.2.0/24", "AS64500"},
		{EdgeAnnouncedBy, "203.0.113.9", "AS64496"},
		{EdgeAnnouncedBy, "198.51.100.7", "AS64500"},
		{EdgeExposes, "www.acme.example", "www.acme.example:443"},
		{EdgeExposes, "192.0.2.10", "192.0.2.10:3389"},
		{EdgeExposes, "2001:db8::1", "[2001:db8::1]:443"},
		// a finding is on its service, else its host, else the subject
		{EdgeAffects, "Remote access open to the Internet: 192.0.2.10:3389", "192.0.2.10:3389"},
		{EdgeAffects, "Software with a known vulnerability: nginx 1.18.0", "www.acme.example:443"},
		{EdgeAffects, "No DMARC policy: mail.acme.example", "mail.acme.example"},
		{EdgeAffects, "A management page: [2001:db8::1]:443", "[2001:db8::1]:443"},
		{EdgeAffects, "Staff named in public", "Acme Example"},
		// and the other way, so that a path from the subject ends at one
		{EdgeHasFinding, "192.0.2.10:3389", "Remote access open to the Internet: 192.0.2.10:3389"},
		{EdgeHasFinding, "www.acme.example:443", "Software with a known vulnerability: nginx 1.18.0"},
		{EdgeHasFinding, "Acme Example", "Staff named in public"},
	} {
		if !has(g, c[0], c[1], c[2]) {
			t.Errorf("no %s edge from %s to %s among: %s", c[0], c[1], c[2], edges(g, c[0]))
		}
	}
	// an address the subject does not hold is there, and not held
	if has(g, EdgeHolds, "Acme Example", "203.0.113.9") || has(g, EdgeInNetwork, "198.51.100.7", "192.0.2.0/24") {
		t.Errorf("held: %s; in networks: %s", edges(g, EdgeHolds), edges(g, EdgeInNetwork))
	}
	provider, _ := named(g, KindAddress, "203.0.113.9")
	own, _ := named(g, KindSystem, "AS64500")
	other, _ := named(g, KindSystem, "AS64496")
	if provider.Properties["held"] != false || own.Properties["held"] != true || other.Properties["held"] != false ||
		own.Properties["number"] != 64500 {
		t.Errorf("held: %v %v %v", provider.Properties, own.Properties, other.Properties)
	}
	// a name a finding is about that the subject does not have is there,
	// and not held either
	mail, _ := named(g, KindName, "mail.acme.example")
	vpn, _ := named(g, KindName, "vpn.acme.example")
	if mail.Properties["held"] != false || vpn.Properties["held"] != true || vpn.Properties["assetid"] != "id-vpn.acme.example" ||
		has(g, EdgeHolds, "Acme Example", "mail.acme.example") {
		t.Errorf("held names: %v %v", mail.Properties, vpn.Properties)
	}
	flaw, _ := named(g, KindFinding, "Software with a known vulnerability: nginx 1.18.0")
	if flaw.Properties["severity"] != "high" || flaw.Properties["vulnerability"] != "CVE-2021-23017" ||
		flaw.Properties["knownexploited"] != true || flaw.Properties["cvss"] != 7.7 || flaw.Properties["source"] != "OWASP Amass" {
		t.Errorf("the finding: %v", flaw.Properties)
	}
	var written bytes.Buffer
	if err := g.Write(&written); err != nil || strings.Contains(written.String(), "A Person") ||
		strings.Contains(written.String(), "123456789012") {
		t.Errorf("the graph names what it must not: %v", err)
	}
}

// A graph of the assets holds no finding, and one of the findings holds
// only the assets they are about; anything else asked for is refused.
func TestInclude(t *testing.T) {
	g := build(t, Options{Include: "assets"})
	if g.Count(KindFinding) != 0 || g.Count(KindName) != 2 || g.Count(KindService) != 3 || edges(g, EdgeAffects) != "" {
		t.Errorf("a graph of assets: %d findings, %d names", g.Count(KindFinding), g.Count(KindName))
	}
	g = build(t, Options{Include: " Findings "})
	if g.Count(KindFinding) != 6 || g.Count(KindSubject) != 1 || g.Count(KindNetwork) != 0 || g.Count(KindName) != 1 ||
		g.Count(KindService) != 3 || edges(g, EdgeHolds) != "" {
		t.Errorf("a graph of findings: %d names, %d services, held: %s", g.Count(KindName), g.Count(KindService),
			edges(g, EdgeHolds))
	}
	if _, err := Build(input(t), Options{Include: "people"}); err == nil ||
		!strings.Contains(err.Error(), "a BloodHound graph holds all, assets, findings") || (Options{Include: "x"}).Check() == nil ||
		(Options{}).Check() != nil {
		t.Errorf("a graph of people: %v", err)
	}
}

// A finding about a host that is no node yet brings it: as the subject's
// own when it holds it, as another party's when it does not have it, and
// not at all when it is an address the list left out, where the finding
// is on the subject.
func TestFindingHosts(t *testing.T) {
	in := input(t)
	in.Findings = []export.Finding{
		{Lens: "exposure", Kind: "web_admin", Title: "A management page", Severity: "low", Asset: "VPN.acme.example.",
			AssetType: "FQDN"},
		{Lens: "lookalikes", Kind: "lookalike", Title: "A look-alike domain", Severity: "medium", Asset: "acrne.example",
			AssetType: "FQDN"},
		{Lens: "exposure", Kind: "open", Title: "An open service", Severity: "low", Asset: "8080/tcp", AssetType: "Service",
			Via: "203.0.113.9"},
		{Lens: "exposure", Kind: "open", Title: "An open service", Severity: "low", Asset: "8080/tcp", AssetType: "Service",
			Via: "198.51.100.200"},
	}
	in.Named = export.Identify(in.SubjectType, in.Subject, in.Findings)
	g, err := Build(in, Options{Include: IncludeFindings})
	if err != nil {
		t.Fatal(err)
	}
	vpn, _ := named(g, KindName, "vpn.acme.example")
	like, _ := named(g, KindName, "acrne.example")
	provider, _ := named(g, KindAddress, "203.0.113.9")
	unknown, _ := named(g, KindAddress, "198.51.100.200")
	if g.Count(KindName) != 2 || g.Count(KindAddress) != 2 || vpn.Properties["held"] != true ||
		like.Properties["held"] != false || provider.Properties["held"] != false || provider.Properties["version"] != 4 ||
		unknown.Properties["held"] != false || len(g.Edges) != 8 || len(strings.Split(edges(g, EdgeHasFinding), "; ")) != 4 {
		t.Errorf("the hosts of findings: %d names, %d addresses, %v %v %v %v", g.Count(KindName), g.Count(KindAddress),
			vpn.Properties, like.Properties, provider.Properties, unknown.Properties)
	}
	// only the subject's own: the provider's address is not in the list
	in.List, err = targets.Build(in.Held, targets.Options{Include: "names,addresses,networks,services", Own: true,
		Origins: in.Origins})
	if err != nil {
		t.Fatal(err)
	}
	g, err = Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := named(g, KindAddress, "203.0.113.9"); ok || !has(g, EdgeAffects, "An open service: 203.0.113.9:8080",
		"Acme Example") || g.Count(KindFinding) != 4 {
		t.Errorf("its own alone: %s", edges(g, EdgeAffects))
	}
}

// What is written is a payload BloodHound takes: IDs without a colon and
// the same from one export to the next, at most three kinds a node, none
// reserved, edge kinds of letters, digits and underscores, properties
// that are plain values, and the source kind.
func TestWrite(t *testing.T) {
	var first, second bytes.Buffer
	if err := build(t, Options{}).Write(&first); err != nil {
		t.Fatal(err)
	}
	if err := build(t, Options{}).Write(&second); err != nil || first.String() != second.String() {
		t.Fatalf("two exports of the same differ: %v", err)
	}
	var doc struct {
		Metadata map[string]string `json:"metadata"`
		Graph    struct {
			Nodes []Node `json:"nodes"`
			Edges []struct {
				Kind  string            `json:"kind"`
				Start map[string]string `json:"start"`
				End   map[string]string `json:"end"`
			} `json:"edges"`
		} `json:"graph"`
	}
	if err := json.Unmarshal(first.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Metadata) != 1 || doc.Metadata["source_kind"] != "Amass" || len(doc.Graph.Nodes) != 21 {
		t.Errorf("metadata %v, %d nodes", doc.Metadata, len(doc.Graph.Nodes))
	}
	ids := map[string]bool{}
	reserved := regexp.MustCompile(`^(?i)tag(_|$)`)
	for _, n := range doc.Graph.Nodes {
		if ids[n.ID] || strings.Contains(n.ID, ":") || !strings.HasPrefix(n.ID, "amass-") || len(n.ID) != 38 {
			t.Errorf("node ID %q", n.ID)
		}
		ids[n.ID] = true
		if len(n.Kinds) < 1 || len(n.Kinds) > 3 || !strings.HasPrefix(n.Kinds[0], "Amass_") || reserved.MatchString(n.Kinds[0]) {
			t.Errorf("kinds %v of %s", n.Kinds, n.ID)
		}
		for key, value := range n.Properties {
			switch value.(type) {
			case string, float64, bool:
			case []any:
			default:
				t.Errorf("property %s of %s is %T", key, n.ID, value)
			}
			if key != strings.ToLower(key) || key == "objectid" || key == "lastseen" {
				t.Errorf("property name %q", key)
			}
		}
	}
	kind := regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	for _, e := range doc.Graph.Edges {
		if !kind.MatchString(e.Kind) || !ids[e.Start["value"]] || !ids[e.End["value"]] || e.Start["match_by"] != "id" ||
			e.End["match_by"] != "id" {
			t.Errorf("edge %+v", e)
		}
	}
	if ID(KindAddress, "2001:DB8::1 ") != ID(KindAddress, "2001:db8::1") || ID(KindName, "a") == ID(KindAddress, "a") {
		t.Error("IDs")
	}
	if path := os.Getenv("AMASS_BLOODHOUND_SAMPLE"); path != "" {
		if err := os.WriteFile(path, first.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
