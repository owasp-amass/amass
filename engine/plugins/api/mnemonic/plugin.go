// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package mnemonic reads mnemonic's public passive DNS database for the
// addresses in scope: the names its sensors saw resolve to each one. A name in
// scope is stored and dispatched, as any subdomain source's is. A name outside
// the scope that resolved to the address within the last 30 days is stored with
// its address record (FQDN --dns_record A/AAAA--> IPAddress), so a domain
// whose hosts point into the organization's own address space is seen
// beside the other evidence the related-domains lens weighs; it is not
// dispatched. An address more than 20 registered domains resolved to is a
// shared host, and only its names in scope are kept.
//
// The source is keyless and runs by default. Public users see only TLP white
// records and may ask 10 times a minute and 1,000 times a day; when mnemonic
// says the limit is reached, the collector waits as long as it says.
package mnemonic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

const (
	// recentDays is how recently a name outside the scope must have
	// resolved to the address for its record to be stored.
	recentDays = 30
	// sharedHost is the most registered domains an address may serve
	// before only its names in scope are kept.
	sharedHost = 20
	// queryLimit is the most records asked for at once, the public cap.
	queryLimit = 1000
)

type mnemonic struct {
	name   string
	api    string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
	now    func() time.Time

	// until is when mnemonic said the resource limit lifts
	mu    sync.Mutex
	until time.Time
}

// NewMnemonic returns the mnemonic passive DNS collector.
func NewMnemonic() et.Plugin {
	return &mnemonic{
		name:   "Mnemonic-PDNS",
		api:    "https://api.mnemonic.no/pdns/v3",
		rlimit: rate.NewLimiter(rate.Every(7*time.Second), 1),
		// sensors' observations, possibly stale
		source: &et.Source{Name: "Mnemonic-PDNS", Confidence: 70},
		now:    time.Now,
	}
}

func (p *mnemonic) Name() string { return p.name }

func (p *mnemonic) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	name := p.name + "-Handler"
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         name,
		Position:     30,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.IPAddress,
		Callback:     func(e *et.Event) error { return p.check(e, name) },
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *mnemonic) Stop() { p.log.Info("Plugin stopped") }

// record is one passive DNS record.
type record struct {
	RRType    string `json:"rrtype"`
	Query     string `json:"query"`
	Answer    string `json:"answer"`
	LastSeen  int64  `json:"lastSeenTimestamp"`
	FirstSeen int64  `json:"firstSeenTimestamp"`
}

type answer struct {
	ResponseCode int      `json:"responseCode"`
	Data         []record `json:"data"`
	MetaData     struct {
		MillisUntilResourcesAvailable int64 `json:"millisUntilResourcesAvailable"`
	} `json:"metaData"`
}

// errLimited says mnemonic's resource limit is reached.
var errLimited = errors.New("resource limit exceeded")

func (p *mnemonic) check(e *et.Event, handler string) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return nil
	}
	if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf <= 0 {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.FQDN), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) || p.limited() {
		return nil
	}

	addr := ip.Address.String()
	recs, err := p.query(e, addr)
	logged := slog.Group("plugin", "name", p.name, "handler", handler)
	if err != nil {
		e.Session.Log().Info("passive DNS lookup failed", "address", addr, "error", err.Error(), logged)
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)

	inScope, outside := p.names(e, addr, recs)
	if len(inScope) > 0 {
		support.ProcessFQDNsWithSource(e, support.StoreFQDNsWithSource(e.Session, inScope, p.source, p.name,
			handler), p.source)
	}
	for name, rrType := range outside {
		p.storeRecord(e, name, rrType)
	}
	e.Session.Log().Info("passive DNS names read", "address", addr, "in_scope", len(inScope),
		"outside", len(outside), logged)
	return nil
}

// names sorts the names that resolved to addr into those in scope and the
// recent ones outside it, with their record types, unless the address serves
// more registered domains than sharedHost.
func (p *mnemonic) names(e *et.Event, addr string, recs []record) ([]string, map[string]int) {
	var inScope []string
	outside := map[string]int{}
	apexes := map[string]bool{}
	cutoff := p.now().Add(-recentDays * 24 * time.Hour).UnixMilli()
	seen := map[string]bool{}
	for _, r := range recs {
		rrType := 0
		switch strings.ToLower(r.RRType) {
		case "a":
			rrType = 1
		case "aaaa":
			rrType = 28
		}
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Query), "."))
		if rrType == 0 || r.Answer != addr || name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if apex := graph.RegisteredDomain(name); apex != "" {
			apexes[apex] = true
		}
		if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: name}, 0); conf > 0 {
			inScope = append(inScope, name)
		} else if r.LastSeen >= cutoff {
			outside[name] = rrType
		}
	}
	if len(apexes) > sharedHost {
		outside = nil
	}
	return inScope, outside
}

// storeRecord stores a name outside the scope with its address record.
func (p *mnemonic) storeRecord(e *et.Event, name string, rrType int) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	fqdn, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name}, p.source)
	if err != nil || fqdn == nil {
		return
	}
	_, _ = support.Relate(ctx, e.Session, fqdn, &oamdns.BasicDNSRelation{
		Name:   "dns_record",
		Header: oamdns.RRHeader{RRType: rrType, Class: 1},
	}, e.Entity, p.source)
}

// limited reports whether mnemonic said the resource limit is reached and
// it has not lifted yet.
func (p *mnemonic) limited() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now().Before(p.until)
}

// query asks for the address's records.
func (p *mnemonic) query(e *et.Event, addr string) ([]record, error) {
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	u := fmt.Sprintf("%s/%s?limit=%d", p.api, url.PathEscape(addr), queryLimit)
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: u})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("no answer")
	}

	var a answer
	_ = json.Unmarshal([]byte(resp.Body), &a)
	switch {
	case resp.StatusCode == http.StatusPaymentRequired:
		wait := time.Duration(a.MetaData.MillisUntilResourcesAvailable) * time.Millisecond
		if wait <= 0 {
			wait = time.Hour
		}
		p.mu.Lock()
		p.until = p.now().Add(wait)
		p.mu.Unlock()
		return nil, errLimited
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return a.Data, nil
}
