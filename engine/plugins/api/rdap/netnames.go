// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"golang.org/x/net/publicsuffix"
)

// netNames asks the registry for the other networks named like an IP network
// record whose name carries the label of a domain in scope (EXISP-UTICA-01 for
// utica.edu): an ISP names the networks it reassigns to a customer alike, even
// when it hides the customer as Private Customer. Each network found is
// stored as a Netblock with its IPNetRecord, and the record searched for and
// each one found carry the search pattern (semantics.NetNameSearchProperty);
// the related-infrastructure lens decides what they are worth
// (ipnet-name-own-domain). See internal/semantics/network_names.json.
type netNames struct {
	name    string
	plugin  *rdapPlugin
	catalog semantics.NetworkNames
	// asked holds the patterns searched for in each session, so the records
	// a search stores do not search again
	asked sync.Map
}

func newNetNames(rd *rdapPlugin) *netNames {
	return &netNames{name: rd.name + "-Network-Names-Handler", plugin: rd, catalog: semantics.NetworkNamesCatalog()}
}

func (n *netNames) check(e *et.Event) error {
	rec, ok := e.Entity.Asset.(*oamreg.IPNetRecord)
	if !ok || !strings.EqualFold(rec.WhoisServer, n.catalog.Search.WhoisServer) || !n.namesScope(e, rec.Name) {
		return nil
	}
	pattern := n.catalog.SearchPattern(rec.Name)
	if pattern == "" {
		return nil
	}
	if _, done := n.asked.LoadOrStore(e.Session.ID().String()+"|"+pattern, true); done {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPNetRecord), string(oam.Netblock), n.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, n.plugin.source, since) {
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, n.plugin.source)

	found := n.search(e, pattern)
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	support.AddProperty(ctx, e.Session, e.Entity, semantics.NetNameSearchProperty, pattern)
	cancel()
	stored := 0
	for _, s := range found {
		stored += n.store(e, s, pattern)
	}
	e.Session.Log().Info("networks named like a network record", "name", rec.Name, "pattern", pattern,
		"found", len(found), "stored", stored, slog.Group("plugin", "name", n.plugin.name, "handler", n.name))
	return nil
}

// namesScope reports whether a net name carries the label of a registered
// domain in scope.
func (n *netNames) namesScope(e *et.Event, netName string) bool {
	for _, d := range e.Session.Scope().Domains() {
		reg, err := publicsuffix.EffectiveTLDPlusOne(d)
		if err == nil && n.catalog.Carries(netName, n.catalog.Label(reg)) {
			return true
		}
	}
	return false
}

// searchNet is one network of an RDAP RIR search answer (RFC 9910,
// ipSearchResults), with its CIDR blocks (the cidr0 extension).
type searchNet struct {
	Handle       string   `json:"handle"`
	StartAddress string   `json:"startAddress"`
	EndAddress   string   `json:"endAddress"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Country      string   `json:"country"`
	ParentHandle string   `json:"parentHandle"`
	Port43       string   `json:"port43"`
	Status       []string `json:"status"`
	Events       []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	CIDRs []struct {
		V4     string `json:"v4prefix"`
		V6     string `json:"v6prefix"`
		Length int    `json:"length"`
	} `json:"cidr0_cidrs"`
}

// search returns the networks the registry names like pattern, at most the
// catalog's max_results.
func (n *netNames) search(e *et.Event, pattern string) []searchNet {
	_ = support.WaitLimit(e.Session.Ctx(), n.plugin.rlimit)
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.catalog.Search.URL+url.QueryEscape(pattern), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/rdap+json")
	resp, err := n.plugin.client.HTTP.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var answer struct {
		Results []searchNet `json:"ipSearchResults"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&answer); err != nil {
		return nil
	}
	if len(answer.Results) > n.catalog.Search.MaxResults {
		answer.Results = answer.Results[:n.catalog.Search.MaxResults]
	}
	return answer.Results
}

// store records each CIDR block of a network found as a Netblock with its
// IPNetRecord, which carries the search pattern, and returns how many were
// stored.
func (n *netNames) store(e *et.Event, s searchNet, pattern string) int {
	ipnet := &rdap.IPNetwork{Handle: s.Handle, StartAddress: s.StartAddress, EndAddress: s.EndAddress,
		Name: s.Name, Type: s.Type, Country: s.Country, ParentHandle: s.ParentHandle, Port43: s.Port43,
		Status: s.Status}
	for _, ev := range s.Events {
		ipnet.Events = append(ipnet.Events, rdap.Event{Action: ev.Action, Date: ev.Date})
	}

	stored := 0
	for _, c := range s.CIDRs {
		prefix, kind, ok := searchPrefix(c.V4, c.V6, c.Length)
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
		block, err := e.Session.DB().CreateAsset(ctx, &network.Netblock{CIDR: prefix, Type: kind})
		if err == nil && block != nil {
			support.AddSource(ctx, e.Session, block, n.plugin.source)
			if rec := n.plugin.netblock.store(e, ipnet, block); rec != nil {
				support.AddProperty(ctx, e.Session, rec, semantics.NetNameSearchProperty, pattern)
				stored++
			}
		}
		cancel()
	}
	return stored
}

// searchPrefix returns a cidr0 block as a prefix and its address family.
func searchPrefix(v4, v6 string, length int) (netip.Prefix, string, bool) {
	addr, kind := v4, "IPv4"
	if addr == "" {
		addr, kind = v6, "IPv6"
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, "", false
	}
	p, err := a.Prefix(length)
	if err != nil || p.Addr() != a {
		return netip.Prefix{}, "", false
	}
	return p, kind, true
}
