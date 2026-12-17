// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package geofeed reads the country a network's owner says an IP address is
// in, from the geofeed (RFC 8805) its registration names (RFC 9632, RFC 9877),
// and keeps it as a property of the address (graph.GeoCountryProperty), with
// the feed's URL (graph.GeofeedProperty). It is a check only: no position is
// made from a feed, and the explorer and the tools show where the other
// sources' countries disagree with the owner's.
//
// The RDAP collector keeps the geofeed a registry names on the network's
// registration (IPNetRecord). An address is read once its network's
// registration is stored: when the address comes first, it waits for the
// registration. A feed's line is taken only for the network whose
// registration names the feed. Each feed is fetched once a day at most.
package geofeed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"golang.org/x/time/rate"
)

// maxFeed bounds a feed's size; maxFeeds the feeds kept; feedLife how long
// one is kept before it is fetched again.
const (
	maxFeed  = 32 << 20
	maxFeeds = 256
	feedLife = 24 * time.Hour
)

// maxWaiting bounds the addresses waiting for their network's registration.
const maxWaiting = 1 << 14

type plugin struct {
	name   string
	source *et.Source
	log    *slog.Logger
	rlimit *rate.Limiter
	now    func() time.Time

	mu    sync.Mutex
	feeds map[string]cached
	// waiting are the addresses whose network's registration is not stored
	// yet, by session
	waiting map[waitKey]*dbt.Entity
}

type cached struct {
	f       feed
	fetched time.Time
}

type waitKey struct {
	session uuid.UUID
	addr    netip.Addr
}

// NewGeofeed returns the geofeed plugin.
func NewGeofeed() et.Plugin {
	return &plugin{
		name:    "Geofeed",
		source:  &et.Source{Name: "Geofeed", Confidence: 80},
		rlimit:  rate.NewLimiter(rate.Every(500*time.Millisecond), 1),
		now:     time.Now,
		feeds:   map[string]cached{},
		waiting: map[waitKey]*dbt.Entity{},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	for _, h := range []*et.Handler{
		{Plugin: p, Name: p.name + "-IPAddress", Position: 45, MaxInstances: support.MinHandlerInstances,
			Transforms: []string{string(oam.GeoLocation)}, EventType: oam.IPAddress, Callback: p.checkAddress},
		{Plugin: p, Name: p.name + "-IPNetRecord", Position: 50, MaxInstances: support.MinHandlerInstances,
			Transforms: []string{string(oam.GeoLocation)}, EventType: oam.IPNetRecord, Callback: p.checkRecord},
	} {
		if err := r.RegisterHandler(h); err != nil {
			return err
		}
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

// checkAddress reads an address's country from its network's geofeed, or
// leaves it waiting for the network's registration.
func (p *plugin) checkAddress(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	if reserved, _ := amassnet.IsReservedAddress(ip.Address.String()); reserved {
		return nil
	}
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	rec := registrationOf(ctx, e.Session, e.Entity, ip.Address)
	if rec == nil {
		p.wait(e.Session.ID(), ip.Address, e.Entity)
		return nil
	}
	if p.read(ctx, e.Session, e.Entity, ip.Address, rec) {
		support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	}
	return nil
}

// checkRecord reads, for the addresses waiting for a network's registration,
// their country from the geofeed it names.
func (p *plugin) checkRecord(e *et.Event) error {
	rec, ok := e.Entity.Asset.(*oamreg.IPNetRecord)
	if !ok {
		return errors.New("failed to extract the IPNetRecord asset")
	}
	waiting := p.take(e.Session.ID(), rec.CIDR)
	if len(waiting) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	for addr, ent := range waiting {
		if p.read(ctx, e.Session, ent, addr, e.Entity) {
			support.MarkAssetMonitored(e.Session, ent, p.source)
		}
	}
	return nil
}

// read stores the country the feed named by the registration gives the
// address, and reports whether the address was answered: a registration
// without a feed answers it too.
func (p *plugin) read(ctx context.Context, sess et.Session, ent *dbt.Entity, addr netip.Addr,
	recEnt *dbt.Entity) bool {
	rec, ok := recEnt.Asset.(*oamreg.IPNetRecord)
	if !ok {
		return false
	}
	url := feedURL(ctx, sess, recEnt)
	if url == "" {
		return true
	}
	f, err := p.feed(ctx, sess, url)
	if err != nil {
		sess.Log().Info("geofeed not read", "url", url, "error", err, slog.Group("plugin", "name", p.name))
		return false
	}
	l, found := f.lookup(addr, rec.CIDR)
	if found && support.StoreStatedCountry(ctx, sess, ent, l.country, p.source) {
		support.AddProperty(ctx, sess, ent, graph.GeofeedProperty, url, p.source)
	}
	return true
}

// feed returns the geofeed at url, fetched at most once a day.
func (p *plugin) feed(ctx context.Context, sess et.Session, url string) (feed, error) {
	p.mu.Lock()
	c, ok := p.feeds[url]
	p.mu.Unlock()
	if ok && p.now().Sub(c.fetched) < feedLife {
		return c.f, nil
	}

	_ = support.WaitLimit(ctx, p.rlimit)
	sess.NetSem().Acquire()
	resp, err := amasshttp.RequestWebPage(ctx, sess.Clients().General, &amasshttp.Request{URL: url, MaxBytes: maxFeed})
	sess.NetSem().Release()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	f := parseFeed(resp.Body)

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.feeds) >= maxFeeds {
		p.feeds = map[string]cached{}
	}
	p.feeds[url] = cached{f: f, fetched: p.now()}
	return f, nil
}

func (p *plugin) wait(session uuid.UUID, addr netip.Addr, ent *dbt.Entity) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.waiting) >= maxWaiting {
		p.waiting = map[waitKey]*dbt.Entity{}
	}
	p.waiting[waitKey{session: session, addr: addr.Unmap()}] = ent
}

// take removes and returns a session's addresses waiting within a network.
func (p *plugin) take(session uuid.UUID, within netip.Prefix) map[netip.Addr]*dbt.Entity {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[netip.Addr]*dbt.Entity{}
	for k, ent := range p.waiting {
		if k.session == session && within.Contains(k.addr) {
			out[k.addr] = ent
			delete(p.waiting, k)
		}
	}
	return out
}

// registrationOf returns the registration (IPNetRecord) of the narrowest
// stored network holding the address (Netblock --contains--> IPAddress,
// Netblock --registration--> IPNetRecord), or nil.
func registrationOf(ctx context.Context, sess et.Session, ent *dbt.Entity, addr netip.Addr) *dbt.Entity {
	in, err := sess.DB().IncomingEdges(ctx, ent, time.Time{}, "contains")
	if err != nil {
		return nil
	}
	var best *dbt.Entity
	bits := -1
	for _, nbEnt := range amassdb.EachEdgeEnd(ctx, sess.DB(), in, true) {
		nb, ok := nbEnt.Asset.(*oamnet.Netblock)
		if !ok || !nb.CIDR.Contains(addr) || nb.CIDR.Bits() <= bits {
			continue
		}
		out, err := sess.DB().OutgoingEdges(ctx, nbEnt, time.Time{}, "registration")
		if err != nil {
			continue
		}
		for _, recEnt := range amassdb.EachEdgeEnd(ctx, sess.DB(), out, false) {
			if _, ok := recEnt.Asset.(*oamreg.IPNetRecord); ok {
				best, bits = recEnt, nb.CIDR.Bits()
				break
			}
		}
	}
	return best
}

// feedURL is the geofeed a registration names, or "".
func feedURL(ctx context.Context, sess et.Session, rec *dbt.Entity) string {
	tags, err := sess.DB().FindEntityTags(ctx, rec, time.Time{}, graph.GeofeedProperty)
	if err != nil {
		return ""
	}
	for _, t := range tags {
		if v := t.Property.Value(); v != "" {
			return v
		}
	}
	return ""
}
