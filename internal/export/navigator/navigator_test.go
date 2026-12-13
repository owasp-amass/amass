// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package navigator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

func findings() []export.Finding {
	remote := func(asset, severity string) export.Finding {
		return export.Finding{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet",
			Severity: severity, Asset: asset, AssetType: "FQDN", Tactic: "Initial Access",
			Techniques: []string{"T1133", "T1078"}}
	}
	out := []export.Finding{
		remote("vpn.acme.example", "medium"),
		remote("rdp.acme.example", "medium"),
		remote("vpn.acme.example", "medium"),
		{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
			Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "CVE-2021-23017",
			Tactic: "Initial Access", Techniques: []string{"T1190"}},
		{Lens: "exposure", Kind: "login_page", Title: "Login page", Severity: "low", Asset: "3389/tcp",
			AssetType: "Service", Via: "rdp.acme.example", Tactic: "Initial Access", Techniques: []string{"T1133"}},
		// people are counted, never named
		{Lens: "people", Kind: "staff", Title: "Staff named in public", Severity: "info", Asset: "A Person",
			AssetType: "Person", Tactic: "Reconnaissance", Techniques: []string{"T1598"}},
		{Lens: "people", Kind: "staff", Title: "Staff named in public", Severity: "info", Count: 40,
			Tactic: "Reconnaissance", Techniques: []string{"T1598"}},
		// a tactic is not a technique, and a finding with no step adds nothing
		{Lens: "trust", Kind: "shared_host", Title: "Shared host", Severity: "medium", Asset: "files.acme.example",
			AssetType: "FQDN", Tactic: "Lateral Movement", Techniques: []string{"TA0008"}},
		{Lens: "inventory", Kind: "note", Title: "A note", Severity: "info", Asset: "www.acme.example", AssetType: "FQDN"},
	}
	for i := 0; i < 12; i++ {
		out = append(out, export.Finding{Lens: "dangling", Kind: "claimable_alias", Title: "Claimable alias",
			Severity: "high", Asset: fmt.Sprintf("old%02d.acme.example", i), AssetType: "FQDN",
			Tactic: "Resource Development", Techniques: []string{"T1584.001"}})
	}
	return out
}

func build() Layer {
	return Build(findings(), Options{Subject: "Acme Example", SubjectType: "Organization",
		At: time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC), Scope: "Q1 external test"})
}

// A layer holds an entry for each technique a finding's step uses, under
// no tactic of its own, scored by its most severe finding, with a line
// for each kind of finding and the assets counted, the named ones listed.
func TestBuild(t *testing.T) {
	l := build()
	if l.Techniques() != 5 {
		t.Fatalf("%d techniques: %+v", l.Techniques(), l.doc.Techniques)
	}
	by := map[string]technique{}
	var order []string
	for _, tech := range l.doc.Techniques {
		by[tech.ID] = tech
		order = append(order, tech.ID)
		if !tech.Enabled || len(tech.Metadata) != 3 {
			t.Errorf("entry %+v", tech)
		}
	}
	if strings.Join(order, " ") != "T1078 T1133 T1190 T1584.001 T1598" {
		t.Errorf("the entries in order: %v", order)
	}
	remote := by["T1133"]
	if remote.Score != 3 || remote.Comment != "Remote access open to the Internet "+
		"(medium): 2: rdp.acme.example, vpn.acme.example\nLogin page (low): 1: rdp.acme.example:3389" ||
		remote.Metadata[0].Value != "medium" || remote.Metadata[1].Value != "2" || remote.Metadata[2].Value != "3" {
		t.Errorf("remote services: %+v", remote)
	}
	if by["T1078"].Score != 3 || by["T1190"].Score != 4 ||
		by["T1190"].Comment != "Software with a known vulnerability (high): 1: nginx 1.18.0" {
		t.Errorf("valid accounts %+v, public application %+v", by["T1078"], by["T1190"])
	}
	alias := by["T1584.001"]
	if alias.Score != 4 || !strings.HasPrefix(alias.Comment,
		"Claimable alias (high): 12: old00.acme.example, ") || !strings.HasSuffix(alias.Comment, "old09.acme.example, and 2 more") {
		t.Errorf("claimable aliases: %+v", alias)
	}
	people := by["T1598"]
	if people.Score != 1 || people.Comment != "Staff named in public (info): 41" || people.Metadata[2].Value != "41" {
		t.Errorf("people: %+v", people)
	}

	// no findings: a layer with no entries, which still loads
	if empty := Build(nil, Options{Subject: "acme.example"}); empty.Techniques() != 0 {
		t.Errorf("a layer of nothing: %+v", empty.doc)
	}
}

// What is written is a layer of format 4.5 for the enterprise matrix,
// with the fields the format requires and no person's name.
func TestWrite(t *testing.T) {
	var written bytes.Buffer
	if err := build().Write(&written); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		Versions struct {
			Layer, Navigator string
		} `json:"versions"`
		Techniques []map[string]any `json:"techniques"`
		Gradient   struct {
			Colors   []string
			MinValue int
			MaxValue int
		} `json:"gradient"`
		LegendItems []map[string]string `json:"legendItems"`
		Metadata    []map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(written.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Name != "OWASP Amass: Acme Example" || doc.Domain != "enterprise-attack" || doc.Versions.Layer != "4.5" ||
		doc.Versions.Navigator != "5.0.0" || len(doc.Techniques) != 5 || len(doc.Gradient.Colors) != 4 ||
		doc.Gradient.MinValue != 1 || doc.Gradient.MaxValue != 4 || len(doc.LegendItems) != 4 ||
		doc.LegendItems[0]["label"] != "High" || doc.LegendItems[0]["color"] != doc.Gradient.Colors[3] ||
		len(doc.Metadata) != 3 || doc.Metadata[2]["value"] != "Q1 external test" {
		t.Errorf("the layer:\n%s", written.String())
	}
	for _, tech := range doc.Techniques {
		if _, ok := tech["techniqueID"].(string); !ok {
			t.Errorf("an entry with no technique: %v", tech)
		}
		if _, ok := tech["score"].(float64); !ok {
			t.Errorf("an entry with no score: %v", tech)
		}
		if _, ok := tech["tactic"]; ok {
			t.Errorf("an entry under a tactic of its own: %v", tech)
		}
	}
	if strings.Contains(written.String(), "A Person") || strings.Contains(written.String(), "TA0008") ||
		!strings.Contains(written.String(), "ATT&CK techniques") {
		t.Errorf("the layer names what it must not:\n%s", written.String())
	}
	if path := os.Getenv("AMASS_NAVIGATOR_SAMPLE"); path != "" {
		if err := os.WriteFile(path, written.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
