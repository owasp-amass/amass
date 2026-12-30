// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strconv"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/internal/graph"
	oamcontact "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

func TestPlansBindScopeAndMode(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "Example.ORG."}
	p, a := NewPlan(sel, Passive), NewPlan(sel, Active)
	if p.Status != StatusApprovalRequired || a.Status != StatusApprovalRequired || p.ScopeValue != "example.org" {
		t.Fatalf("plans = %+v %+v", p, a)
	}
	if p.ID == a.ID || p.ID != PlanID("domain", "example.org", Passive) {
		t.Errorf("passive and active must have different IDs: %s %s", p.ID, a.ID)
	}
	if len(a.Methods) < 2 || a.Effects == "" {
		t.Errorf("active plan must say what it does: %+v", a)
	}
	if bad := NewPlan(sel, "loud"); bad.Status != StatusUnsupported {
		t.Errorf("unknown mode planned: %+v", bad)
	}

	wide := graph.AssetSelector{Type: "Netblock", Field: "cidr", Value: "8.0.0.0/8"}
	if NewPlan(wide, Active).Status != StatusUnsupported || NewPlan(wide, Passive).Status != StatusApprovalRequired {
		t.Error("active collection of a /8 must be refused, passive allowed")
	}
	for _, s := range []graph.AssetSelector{
		{Type: "IPAddress", Field: "address", Value: "10.0.0.1"},
		{Type: "Organization", Field: "name", Value: "Acme"},
		{Type: "FQDN", Field: "name", Value: "bad..example.org"},
	} {
		if NewPlan(s, Passive).Status != StatusUnsupported {
			t.Errorf("unsafe plan for %+v", s)
		}
	}
}

func TestNormalizePhoneToE164(t *testing.T) {
	// A formatted number with a country code normalizes to E.164.
	for _, in := range []string{"+1 315-555-0100", "+1 (315) 555-0100", "+13155550100"} {
		if got := NormalizePhone(in); got != "+13155550100" {
			t.Errorf("NormalizePhone(%q) = %q, want +13155550100", in, got)
		}
	}
	// A number that cannot be parsed to E.164 is returned trimmed, unchanged,
	// so an exact stored value can still match.
	if got := NormalizePhone("  3155550100  "); got != "3155550100" {
		t.Errorf("NormalizePhone of a bare national number = %q, want 3155550100", got)
	}
}

func TestPhoneSeedScopeValueIsNormalized(t *testing.T) {
	p := NewPlan(graph.AssetSelector{Type: "Phone", Field: "e164", Value: "+1 315-555-0100"}, Passive)
	if p.Status != StatusApprovalRequired || p.ScopeValue != "+13155550100" {
		t.Errorf("phone plan scope value = %q (status %s), want normalized E.164", p.ScopeValue, p.Status)
	}
}

func TestPhoneAndStreetAddressSeedsArePassiveOnly(t *testing.T) {
	phone := graph.AssetSelector{Type: "Phone", Field: "e164", Value: "+1 315 555 0100"}
	addr := graph.AssetSelector{Type: "StreetAddress", Field: "address", Value: "1 Campus Road, Utica NY"}

	// Passive resolves the organizations tied to the seed; the plan is
	// approvable and keeps the phone/location scope type.
	if p := NewPlan(phone, Passive); p.Status != StatusApprovalRequired || p.ScopeType != "phone" ||
		p.Mode != Passive {
		t.Errorf("phone passive plan = %+v", p)
	}
	if p := NewPlan(addr, Passive); p.Status != StatusApprovalRequired || p.ScopeType != "street_address" {
		t.Errorf("address passive plan = %+v", p)
	}

	// Active is refused: a phone or address probes no hosts.
	if NewPlan(phone, Active).Status != StatusUnsupported || NewPlan(addr, Active).Status != StatusUnsupported {
		t.Error("a phone or address was accepted as an active target")
	}

	// A number without enough digits is not a phone.
	if NewPlan(graph.AssetSelector{Type: "Phone", Field: "e164", Value: "12"}, Passive).Status != StatusUnsupported {
		t.Error("a too-short number was accepted as a phone seed")
	}

	// Configure seeds the Phone asset and records it in the scope.
	cfg := config.NewConfig()
	asset, err := Configure(cfg, NewPlan(phone, Passive))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := asset.(oamcontact.Phone); !ok {
		t.Errorf("seed asset = %T, want a Phone", asset)
	}
	if !cfg.Passive || cfg.Active || len(cfg.Scope.Phones) != 1 {
		t.Errorf("phone config = passive %v active %v phones %v", cfg.Passive, cfg.Active, cfg.Scope.Phones)
	}
}

func TestPlanWithMoreTargets(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}
	asn := graph.AssetSelector{Type: "AutonomousSystem", Field: "number", Value: "64500"}
	cidr := graph.AssetSelector{Type: "Netblock", Field: "cidr", Value: "198.51.100.7/24"}

	// one exact target keeps the ID earlier releases gave it
	if p := NewPlanWith(sel, Passive, Options{}); p.ID != PlanID("domain", "example.org", Passive) {
		t.Errorf("a one-target plan's ID changed: %s", p.ID)
	}

	p := NewPlanWith(sel, Active, Options{Also: []graph.AssetSelector{cidr, asn, asn, sel}})
	if p.Status != StatusApprovalRequired || len(p.Also) != 2 || p.Also[0] != (ScopeEntry{"asn", "64500"}) ||
		p.Also[1] != (ScopeEntry{"cidr", "198.51.100.0/24"}) || p.Expand {
		t.Fatalf("plan = %+v", p)
	}

	// the order of the added targets does not matter; their set and
	// expansion do
	if q := NewPlanWith(sel, Active, Options{Also: []graph.AssetSelector{asn, cidr}}); q.ID != p.ID {
		t.Error("the same targets in another order gave another ID")
	}

	e := NewPlanWith(sel, Active, Options{Also: []graph.AssetSelector{asn, cidr}, Expand: true})
	if e.ID == p.ID || p.ID == NewPlan(sel, Active).ID || !e.Expand || !strings.Contains(e.Effects, "in scope itself or admitted") {
		t.Errorf("expansion or added targets did not change the ID, or the effects: %+v", e)
	}

	// an added target meets the target's rules
	wide := graph.AssetSelector{Type: "Netblock", Field: "cidr", Value: "8.0.0.0/8"}
	if bad := NewPlanWith(sel, Active, Options{Also: []graph.AssetSelector{wide}}); bad.Status != StatusUnsupported ||
		!strings.Contains(bad.Reason, "8.0.0.0/8") {
		t.Errorf("a /8 was added to an active plan: %+v", bad)
	}

	private := graph.AssetSelector{Type: "IPAddress", Field: "address", Value: "10.0.0.1"}
	if NewPlanWith(sel, Passive, Options{Also: []graph.AssetSelector{private}}).Status != StatusUnsupported {
		t.Error("a private address was added")
	}

	many := make([]graph.AssetSelector, MaxAlso+1)
	for i := range many {
		many[i] = graph.AssetSelector{Type: "AutonomousSystem", Field: "number", Value: strconv.Itoa(64500 + i)}
	}
	if NewPlanWith(sel, Passive, Options{Also: many}).Status != StatusUnsupported {
		t.Error("more than MaxAlso targets were added")
	}

	// configuring sets every target in scope, expansion as planned, and
	// refuses a plan whose added targets were changed after it was shown
	cfg := config.NewConfig()
	assets, err := configure(cfg, e)
	if err != nil || len(assets) != 3 || !cfg.Widens() || len(cfg.Scope.Domains) != 1 || len(cfg.Scope.ASNs) != 1 ||
		len(cfg.Scope.CIDRs) != 1 {
		t.Fatalf("configure: %v, %d assets, scope %+v, widens %v", err, len(assets), cfg.Scope, cfg.Widens())
	}
	if _, ok := assets[0].(oamdns.FQDN); !ok {
		t.Errorf("the first seed is %T, not the plan's target", assets[0])
	}

	cfg = config.NewConfig()
	if _, err := configure(cfg, p); err != nil || cfg.Widens() {
		t.Errorf("a plan without expansion left the scope able to widen: %v", err)
	}

	tampered := e
	tampered.Also = append([]ScopeEntry{}, e.Also...)
	tampered.Also[1].Value = "203.0.113.0/24"
	if _, err := configure(config.NewConfig(), tampered); err == nil {
		t.Error("a plan whose added targets were changed was configured")
	}

	tampered = e
	tampered.Expand = false
	if _, err := configure(config.NewConfig(), tampered); err == nil {
		t.Error("a plan whose expansion was changed was configured")
	}
}

func TestPlanInterface(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}

	plain := NewPlan(sel, Passive)
	p := NewPlanWith(sel, Passive, Options{Interface: " eth1 "})
	if !p.Approvable() || p.Interface != "eth1" {
		t.Fatalf("plan with an interface: %+v", p)
	}
	if p.ID == plain.ID {
		t.Error("the plan_id does not cover the interface")
	}
	if !strings.Contains(p.Summary(), "interface eth1") || !strings.Contains(p.Effects, "eth1") {
		t.Errorf("the approval text does not name the interface: %q / %q", p.Summary(), p.Effects)
	}

	for _, spec := range []string{"fe80::1%eth0", "192.0.2.10", "en0"} {
		if q := NewPlanWith(sel, Active, Options{Interface: spec}); !q.Approvable() {
			t.Errorf("interface %q was refused: %s", spec, q.Reason)
		}
	}
	for _, spec := range []string{"eth0; rm -rf /", "-iface", strings.Repeat("a", 65)} {
		if q := NewPlanWith(sel, Passive, Options{Interface: spec}); q.Status != StatusUnsupported {
			t.Errorf("interface %q was accepted", spec)
		}
	}

	cfg := config.NewConfig()
	cfg.Interface = "eth0"
	if _, err := configure(cfg, p); err != nil || cfg.Interface != "eth1" {
		t.Errorf("configure: interface %q, %v; want the plan's eth1", cfg.Interface, err)
	}
	cfg.Interface = "eth0"
	if _, err := configure(cfg, plain); err != nil || cfg.Interface != "eth0" {
		t.Errorf("configure without a plan interface: %q, %v; want the configuration's eth0", cfg.Interface, err)
	}

	tampered := p
	tampered.Interface = "eth2"
	if tampered.Approvable() {
		t.Error("a plan whose interface changed after it was shown is still approvable")
	}
}

func TestPlanActiveRoute(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}

	plain := NewPlan(sel, Active)
	p := NewPlanWith(sel, Active, Options{ActiveRoute: "socks5h://tor:9050", ActiveUDPRoute: "eth1"})
	if !p.Approvable() || p.ActiveRoute != "socks5h://tor:9050" || p.ActiveUDPRoute != "eth1" {
		t.Fatalf("plan with an active route: %+v", p)
	}
	if p.ID == plain.ID {
		t.Error("the plan_id does not cover the active route")
	}
	if !strings.Contains(p.Summary(), "socks5h://tor:9050") || !strings.Contains(p.Effects, "not sent at all") {
		t.Errorf("the approval text does not describe the route: %q / %q", p.Summary(), p.Effects)
	}

	for _, opts := range []Options{
		{ActiveRoute: "gopher://tor:70"},
		{ActiveRoute: "socks5h://alice:secret@tor:9050"},
		{ActiveRoute: "eth1", ActiveUDPRoute: "socks5://proxy:1080"},
	} {
		if q := NewPlanWith(sel, Active, opts); q.Status != StatusUnsupported {
			t.Errorf("%+v was accepted", opts)
		}
	}
	if q := NewPlanWith(sel, Passive, Options{ActiveRoute: "eth1"}); q.Status != StatusUnsupported {
		t.Error("a passive plan took an active route")
	}

	cfg := config.NewConfig()
	if _, err := configure(cfg, p); err != nil || cfg.ActiveRoute != "socks5h://tor:9050" || cfg.ActiveUDPRoute != "eth1" {
		t.Errorf("configure: %q, %q, %v", cfg.ActiveRoute, cfg.ActiveUDPRoute, err)
	}

	tampered := p
	tampered.ActiveRoute = "socks5h://elsewhere:9050"
	if tampered.Approvable() {
		t.Error("a plan whose active route changed after it was shown is still approvable")
	}
}
