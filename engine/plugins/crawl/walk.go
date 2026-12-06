// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// crawlMemory is what the plugin remembers of one session.
type crawlMemory struct {
	walked map[string]bool   // the hosts walked or being walked
	sites  map[string]string // the first host whose first page had each fingerprint
	// oneHop are the hosts handed off as a crawl's linked or canonical site:
	// their own event walks them without following their links
	oneHop map[string]bool
}

// memory returns what the plugin remembers of the session. It is forgotten
// when the session ends, so an engine that runs many sessions does not keep
// every host any of them walked. The caller holds mu.
func (c *plugin) memory(sess et.Session) *crawlMemory {
	id := sess.ID().String()
	m := c.sessions[id]
	if m == nil {
		m = &crawlMemory{walked: map[string]bool{}, sites: map[string]string{}, oneHop: map[string]bool{}}
		c.sessions[id] = m
		context.AfterFunc(sess.Ctx(), func() {
			c.mu.Lock()
			delete(c.sessions, id)
			c.mu.Unlock()
		})
	}
	return m
}

// walk walks host's site once in the session, and reports whether it did.
// A host whose first page declares another host in scope its canonical site
// is left for that site, which is walked instead. With follow, the hosts in
// scope the pages link to are walked too, one hop, so an origin whose web
// service was found before the crawler ran is read. Neither is walked inside
// this handler: each is handed off as its own Service event (handOff), so
// one event does not hold a pipeline slot for six sites; a canonical site
// with no stored web service is walked here.
func (c *plugin) walk(e *et.Event, host string, since time.Time, follow bool) bool {
	if !c.begin(e, host) {
		return false
	}
	answered, found, canonical := c.crawl(e, host, since)
	c.end(e, host, answered)
	if canonical != "" {
		if svc := c.webService(e, canonical, false); svc == nil || !c.handOff(e, canonical, svc) {
			c.walk(e, canonical, since, false)
		}
	}
	if !follow {
		return true
	}

	followed := 0
	for _, h := range found {
		if followed >= c.rules.MaxFollowedHosts || e.Session.Ctx().Err() != nil {
			break
		}
		if svc := c.webService(e, h, true); svc != nil && c.handOff(e, h, svc) {
			followed++
		}
	}
	return true
}

// handOff dispatches host's web service as its own event, to be walked
// without following its links (oneHop), and reports whether it did: a host
// already walked or handed off in the session is not.
func (c *plugin) handOff(e *et.Event, host string, svc *dbt.Entity) bool {
	c.mu.Lock()
	m := c.memory(e.Session)
	if m.walked[host] || m.oneHop[host] {
		c.mu.Unlock()
		return false
	}
	m.oneHop[host] = true
	c.mu.Unlock()

	_ = e.Dispatcher.DispatchEvent(&et.Event{Name: host, Entity: svc, Session: e.Session})
	return true
}

// follows reports whether a walk of host follows the hosts its pages link
// to: not when host was handed off as another crawl's linked or canonical
// site.
func (c *plugin) follows(e *et.Event, host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.memory(e.Session).oneHop[host]
}

// begin claims host for the session, reporting false when it was walked or
// is being walked; end releases the claim of a host that answered nothing,
// so a later event of the session may try it again.
func (c *plugin) begin(e *et.Event, host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	m := c.memory(e.Session)
	if m.walked[host] {
		return false
	}
	m.walked[host] = true
	return true
}

func (c *plugin) end(e *et.Event, host string, answered bool) {
	if answered {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.memory(e.Session).walked, host)
}

// webFilesSource is the web files' Robots-Sitemaps plugin, which reads a
// host's robots.txt and sitemaps from the same Service event, earlier in the
// pipeline: at position 41, in the probe phase that finishes before the
// crawler's read phase begins (engine/registry/phases.go).
const webFilesSource = "Robots-Sitemaps"

// webService returns host's stored web service on port 443, or nil. With
// readBefore, only one the Robots-Sitemaps plugin read within its TTL, and
// before this session began: the host serves the web, its sitemaps are
// stored for the crawl's seeds, and no Service event of this session will
// bring the crawler to it. A host the plugin reads during this session has
// its own Service event, which reaches the crawler after the plugin has
// stored its sitemaps; the plugin marks a service when it starts reading it,
// so a mark made during the session does not say its sitemaps are stored
// yet. A host that serves no web is not tried.
func (c *plugin) webService(e *et.Event, host string, readBefore bool) *dbt.Entity {
	ctx, db := e.Session.Ctx(), e.Session.DB()
	fqs, err := db.FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": host})
	if err != nil || len(fqs) == 0 {
		return nil
	}
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Service), string(oam.URL), webFilesSource)
	if err != nil {
		return nil
	}
	src := &et.Source{Name: webFilesSource}
	for _, svc := range c.targets(ctx, e, fqs[0], "port") {
		serv, ok := svc.Asset.(*oamplat.Service)
		if !ok {
			continue
		}
		if _, proto, port, ok := support.ServiceAddress(serv); !ok || proto != "tcp" || port != httpsPort {
			continue
		}
		if !readBefore || (support.AssetMonitoredWithinTTL(e.Session, svc, src, since) &&
			!support.AssetMonitoredWithinTTL(e.Session, svc, src, e.Session.StartTime())) {
			return svc
		}
	}
	return nil
}

// httpsPort is the port of a host's default HTTPS origin.
const httpsPort = 443
