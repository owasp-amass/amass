// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// Owner lookup kinds: the registration a lookup reads, as lens.OwnerLookup
// names them.
const (
	LookupDomain   = "domain"
	LookupNetblock = "netblock"
	LookupASN      = "asn"
)

// Bounds of one owner lookup: how long it may take in all, how often the
// engine is asked whether it is done, and how many of those answers in a
// row must say so.
const (
	lookupTimeout = 2 * time.Minute
	lookupPoll    = time.Second
	lookupSettled = 2
)

// lookupTTL is the ttl, in minutes, of the lookup's transformations: a
// registration is asked for again unless it was asked for in the last one.
const lookupTTL = 1

// OwnerLookupResult is how an owner lookup ended.
type OwnerLookupResult struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// Finished is false when the lookup ran out of time; what it stored
	// before that is kept.
	Finished bool          `json:"finished"`
	Took     time.Duration `json:"took"`
}

// LookupOwner asks the registries for the registration of one domain,
// address block, address or AS number, in a session of its own that does
// only that: the session has no scope, joins no running job, and its
// configuration lets only the RDAP lookups run (and, for a bare address, the
// lookups that find the block and AS holding it), on any asset, whatever its
// standing. What the registry answers is stored as a run stores it. The
// session is ended when its work is done, or after lookupTimeout.
func (m *Manager) LookupOwner(ctx context.Context, kind, value string) (OwnerLookupResult, error) {
	out := OwnerLookupResult{Kind: kind, Value: value}
	asset, err := lookupAsset(kind, value)
	if err != nil {
		return out, err
	}
	if m.Engine == nil || m.Config == nil {
		return out, errors.New("no engine is configured")
	}
	cfg, err := m.Config()
	if err != nil {
		return out, err
	}
	LookupConfig(cfg, asset.AssetType())

	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	resp, err := m.Engine.NewSession(ctx, cfg)
	if err != nil {
		return out, fmt.Errorf("the engine did not start the lookup: %w", err)
	}
	token, err := uuid.Parse(resp.SessionToken)
	if err != nil {
		return out, err
	}
	if resp.Joined {
		// never: a lookup has no scope to share; a session that joined a
		// run is not ended here
		return out, errors.New("the engine joined the lookup to a running job")
	}
	defer func() { _ = m.Engine.TerminateSession(context.WithoutCancel(ctx), token) }()

	if _, err := m.Engine.CreateAsset(ctx, token, asset); err != nil {
		return out, fmt.Errorf("the engine did not take the lookup: %w", err)
	}

	tick := time.NewTicker(orDefault(m.PollInterval, lookupPoll))
	defer tick.Stop()
	settled := 0
	for settled < lookupSettled {
		select {
		case <-ctx.Done():
			out.Took = time.Since(start)
			return out, nil
		case <-tick.C:
		}
		stats, err := m.Engine.SessionStats(ctx, token)
		if err != nil || stats == nil {
			settled = 0
			continue
		}
		stats.RLock()
		completed, total := stats.WorkItemsCompleted, stats.WorkItemsTotal
		stats.RUnlock()
		if total > 0 && completed >= total {
			settled++
		} else {
			settled = 0
		}
	}
	out.Finished, out.Took = true, time.Since(start)
	return out, nil
}

// lookupAsset is the asset a lookup starts from: the domain, the block,
// the address (a block's lookup given an address with no block stored), or
// the AS number.
func lookupAsset(kind, value string) (oam.Asset, error) {
	value = strings.TrimSpace(value)
	switch kind {
	case LookupDomain:
		name := strings.ToLower(strings.TrimSuffix(value, "."))
		if name == "" || strings.ContainsAny(name, " /:@") {
			return nil, fmt.Errorf("%q is not a domain name", value)
		}
		return &oamdns.FQDN{Name: name}, nil
	case LookupNetblock:
		if p, err := netip.ParsePrefix(value); err == nil {
			p = p.Masked()
			return &oamnet.Netblock{CIDR: p, Type: ipType(p.Addr())}, nil
		}
		if a, err := netip.ParseAddr(value); err == nil {
			return &oamnet.IPAddress{Address: a, Type: ipType(a)}, nil
		}
		return nil, fmt.Errorf("%q is not an address or an address block", value)
	case LookupASN:
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(value), "AS"))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%q is not an AS number", value)
		}
		return &oamnet.AutonomousSystem{Number: n}, nil
	}
	return nil, fmt.Errorf("no owner lookup of kind %q", kind)
}

func ipType(a netip.Addr) string {
	if a.Is4() || a.Is4In6() {
		return "IPv4"
	}
	return "IPv6"
}

// recordTargets are what the RDAP record handlers store from a record: its
// contacts and their organizations and people, and its links and servers.
var recordTargets = []string{
	string(oam.ContactRecord), string(oam.Organization), string(oam.Person), string(oam.StreetAddress),
	string(oam.URL), string(oam.FQDN),
}

// lookupTransformations are the only transformations of an owner lookup
// starting from an asset of the type: no FROM->ALL, so no other plugin
// runs (the engine runs a handler only for a transformation naming its
// plugin or one of its targets).
func lookupTransformations(start oam.AssetType) []string {
	keys := []string{
		"Netblock->RDAP", "AutonomousSystem->RDAP", "FQDN->RDAP",
	}
	for _, rec := range []string{string(oam.IPNetRecord), string(oam.AutnumRecord), string(oam.DomainRecord)} {
		keys = append(keys, rec+"->RDAP")
		for _, to := range recordTargets {
			keys = append(keys, rec+"->"+to)
		}
	}
	if start == oam.IPAddress {
		// the block and AS holding a bare address
		keys = append(keys, "IPAddress->BGP.Tools", "IPAddress->Team-Cymru", "IPAddress->IP-Netblock")
	}
	return keys
}

// lookupOff are the other plugins whose handlers take a record of a
// lookup's for one of the record targets: they are turned off.
var lookupOff = []string{
	"DomainRecord->WHOIS", "DomainRecord->Wikidata", "DomainRecord->SchemaOrg",
	"IPNetRecord->Horizontals", "AutnumRecord->Horizontals", "DomainRecord->Horizontals",
}

// LookupConfig makes cfg the configuration of an owner lookup starting from
// an asset of the type: no scope, no job to join, passive, and only the
// lookup's transformations, each on any asset (reach any) and asked again
// after lookupTTL. The databases, credentials and engine settings are kept.
func LookupConfig(cfg *config.Config, start oam.AssetType) {
	cfg.Scope = &config.Scope{}
	cfg.Active, cfg.Passive = false, true
	cfg.SetJoinRunningJobs(false)
	cfg.SetOwnerLookup(true)

	cfg.Transformations = map[string]*config.Transformation{}
	for _, key := range lookupTransformations(start) {
		t := &config.Transformation{TTL: lookupTTL, Confidence: 100, Reach: config.ReachAny}
		_ = t.Split(key)
		cfg.Transformations[key] = t
	}
	off := false
	for _, key := range lookupOff {
		t := &config.Transformation{Active: &off}
		_ = t.Split(key)
		cfg.Transformations[key] = t
	}
}
