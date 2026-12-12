// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// finishWhenSeeded reports every session's work done once the lookup's
// asset has been given to the engine.
func finishWhenSeeded(f *fakeEngine) {
	go func() {
		for range 2000 {
			f.mu.Lock()
			if len(f.seeded) > 0 {
				for _, s := range f.sessions {
					s.WorkItemsCompleted, s.WorkItemsTotal = 1, 1
				}
				f.mu.Unlock()
				return
			}
			f.mu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()
}

// An owner lookup is a session of its own: no scope, no job joined, only
// the RDAP lookups on any asset, ended when its work is done.
func TestLookupOwnerRunsOnlyTheLookup(t *testing.T) {
	f := newFake()
	m := newManager(f, "")
	defer m.Close()
	finishWhenSeeded(f)

	res, err := m.LookupOwner(context.Background(), LookupNetblock, "198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Finished {
		t.Errorf("the lookup did not finish: %+v", res)
	}
	if len(f.seeded) != 1 {
		t.Fatalf("seeded %v", f.seeded)
	}
	if nb, ok := f.seeded[0].(*oamnet.Netblock); !ok || nb.CIDR.String() != "198.51.100.0/24" || nb.Type != "IPv4" {
		t.Errorf("seeded %#v, want the block", f.seeded[0])
	}
	if len(f.terminated) != 1 {
		t.Errorf("the lookup's session was not ended: %v", f.terminated)
	}

	cfg := f.configs[0]
	if !cfg.OwnerLookup() || cfg.JoinsRunningJobs() || cfg.Active || cfg.Scope == nil ||
		len(cfg.Scope.Domains) != 0 {
		t.Errorf("the lookup's configuration: lookup %v, joins %v, active %v, scope %+v", cfg.OwnerLookup(),
			cfg.JoinsRunningJobs(), cfg.Active, cfg.Scope)
	}
	for key, tf := range cfg.Transformations {
		if tf.To == "ALL" {
			t.Errorf("%s lets every plugin run", key)
		}
		if tf.Inactive() {
			continue
		}
		if tf.Reach != config.ReachAny || tf.TTL != lookupTTL {
			t.Errorf("%s: reach %q ttl %d", key, tf.Reach, tf.TTL)
		}
	}
	for _, key := range []string{"Netblock->RDAP", "IPNetRecord->RDAP", "IPNetRecord->ContactRecord"} {
		if cfg.Transformations[key] == nil {
			t.Errorf("no %s", key)
		}
	}
	if cfg.Transformations["IPAddress->Team-Cymru"] != nil {
		t.Error("a block's lookup finds the block holding an address")
	}
	if tf := cfg.Transformations["DomainRecord->WHOIS"]; tf == nil || !tf.Inactive() {
		t.Error("WHOIS takes the lookup's domain record")
	}
}

// The asset a lookup starts from, by kind; what is not one is refused
// before the engine is asked.
func TestLookupAsset(t *testing.T) {
	for _, c := range []struct {
		kind, value string
		want        oam.AssetType
	}{
		{LookupDomain, "Example.COM.", oam.FQDN},
		{LookupNetblock, "198.51.100.7/24", oam.Netblock},
		{LookupNetblock, "2001:db8::1", oam.IPAddress},
		{LookupASN, "AS64500", oam.AutonomousSystem},
		{LookupASN, "64501", oam.AutonomousSystem},
	} {
		a, err := lookupAsset(c.kind, c.value)
		if err != nil || a.AssetType() != c.want {
			t.Errorf("%s %s = %v, %v", c.kind, c.value, a, err)
		}
	}
	if a, _ := lookupAsset(LookupDomain, "Example.COM."); a.(*oamdns.FQDN).Name != "example.com" {
		t.Errorf("domain = %v", a)
	}
	if a, _ := lookupAsset(LookupNetblock, "198.51.100.7/24"); a.(*oamnet.Netblock).CIDR.String() != "198.51.100.0/24" {
		t.Errorf("block = %v", a)
	}
	for _, c := range [][2]string{{LookupDomain, "a b"}, {LookupNetblock, "nowhere"}, {LookupASN, "ASx"},
		{LookupASN, "0"}, {"whois", "example.com"}} {
		if _, err := lookupAsset(c[0], c[1]); err == nil {
			t.Errorf("%s %q was taken", c[0], c[1])
		}
	}

	f := newFake()
	m := newManager(f, "")
	defer m.Close()
	if _, err := m.LookupOwner(context.Background(), LookupASN, "none"); err == nil || len(f.configs) != 0 {
		t.Errorf("a bad lookup reached the engine: %v", err)
	}
}

// A bare address's lookup also finds the block and AS holding it.
func TestLookupOwnerOfAnAddress(t *testing.T) {
	cfg := config.NewConfig()
	LookupConfig(cfg, oam.IPAddress)
	for _, key := range []string{"IPAddress->Team-Cymru", "IPAddress->BGP.Tools", "IPAddress->IP-Netblock",
		"AutonomousSystem->RDAP"} {
		if cfg.Transformations[key] == nil {
			t.Errorf("no %s", key)
		}
	}
}
