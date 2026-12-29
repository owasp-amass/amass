// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The owner pass: once a run's other work has drained, the registration of
// what the run stored and no registration names an owner of is looked up,
// so every asset can be attributed, the third parties' too: the address
// blocks and autonomous systems with no registration record, and the
// registered domains of the names the run stored outside its scope. These
// are lookups in the public registries only; nothing of a third party is
// probed. Each lookup is bounded per run, and an asset the pass looked up
// is not asked again for ownerPassTTL unless the registry did not answer.

const (
	// how many of each the pass looks up in one run: at the plugin's pace of
	// one request every two seconds, about ten minutes at most
	ownerPassNetblocks = 150
	ownerPassSystems   = 50
	ownerPassDomains   = 100
	// ownerPassScan bounds the assets of each type read to find them
	ownerPassScan = 20000
	// ownerPassTTL is how long an asset the pass looked up is not asked again
	ownerPassTTL = 30 * 24 * time.Hour
	// ownerPassCheck is how often the pass checks whether the run drained,
	// and ownerPassSettled how many checks in a row must find it drained
	ownerPassCheck   = 5 * time.Second
	ownerPassSettled = 2
)

// ownerPassSource marks the assets the owner pass looked up, apart from the
// lookups the handlers make.
var ownerPassSource = &et.Source{Name: "RDAP-Owner-Pass", Confidence: 100}

// trackSession starts, on a session's first registration lookup, the watcher
// that runs the owner pass once the session's other work has drained. The
// watcher holds one unit of the session's background work until it is done.
func (rd *rdapPlugin) trackSession(e *et.Event) {
	if e == nil || e.Session == nil || e.Dispatcher == nil {
		return
	}
	// an owner lookup's session asks about its one asset, and is ended as
	// soon as that is done
	if e.Session.Config().OwnerLookup() {
		return
	}
	rd.mu.Lock()
	if rd.sessions == nil {
		rd.sessions = map[uuid.UUID]bool{}
	}
	id := e.Session.ID()
	if rd.sessions[id] {
		rd.mu.Unlock()
		return
	}
	rd.sessions[id] = true
	rd.mu.Unlock()

	started := time.Now()
	e.Session.Stats().AddBackground(1)
	go func() {
		defer support.Guard(e.Session, "RDAP: the owners of the networks found")
		defer e.Session.Stats().AddBackground(-1)
		defer func() {
			rd.mu.Lock()
			delete(rd.sessions, id)
			rd.mu.Unlock()
		}()
		if rd.awaitDrained(e.Session) {
			rd.ownerPass(&et.Event{Session: e.Session, Dispatcher: e.Dispatcher}, started)
		}
	}()
}

// awaitDrained waits until only background work is left in the session,
// and reports whether it was, rather than the session ending first.
func (rd *rdapPlugin) awaitDrained(sess et.Session) bool {
	tick := time.NewTicker(ownerPassCheck)
	defer tick.Stop()
	settled := 0
	for {
		select {
		case <-sess.Ctx().Done():
			return false
		case <-tick.C:
		}
		if sess.Done() {
			return false
		}
		if !support.SessionDrained(sess.Stats()) {
			settled = 0
			continue
		}
		if settled++; settled >= ownerPassSettled {
			return true
		}
	}
}

// ownerTally counts what the pass did with one kind of asset.
type ownerTally struct {
	asked, stored, failed, left int
	// whois counts the domains whose registry has no RDAP service, handed
	// to WHOIS instead
	whois int
}

// ownerPass looks up the registrations the session's stored assets lack.
func (rd *rdapPlugin) ownerPass(tmpl *et.Event, since time.Time) {
	sess := tmpl.Session
	ttl := time.Now().Add(-ownerPassTTL)
	blocks := rd.ownerPassRecords(tmpl, oam.Netblock, since, ttl, ownerPassNetblocks,
		func(e *et.Event) (*dbt.Entity, any, error) { return rd.netblock.query(e, e.Entity) }, rd.ipnet)
	systems := rd.ownerPassRecords(tmpl, oam.AutonomousSystem, since, ttl, ownerPassSystems,
		func(e *et.Event) (*dbt.Entity, any, error) { return rd.autsys.query(e, e.Entity) }, rd.autnum)
	domains := rd.ownerPassDomains(tmpl, since, ttl)

	if blocks.asked+systems.asked+domains.asked == 0 {
		return
	}
	sess.Log().Info("owner pass: registrations looked up for what the run stored with no owner",
		"netblocks", blocks.asked, "netblocks_stored", blocks.stored, "netblocks_failed", blocks.failed,
		"netblocks_left", blocks.left, "systems", systems.asked, "systems_stored", systems.stored,
		"systems_failed", systems.failed, "systems_left", systems.left, "domains", domains.asked,
		"domains_stored", domains.stored, "domains_failed", domains.failed, "domains_left", domains.left,
		"domains_to_whois", domains.whois, slog.Group("plugin", "name", rd.name))
}

// ownerPassRecords looks up the registration of the assets of one type the
// run stored that have none, at most limit of them.
func (rd *rdapPlugin) ownerPassRecords(tmpl *et.Event, atype oam.AssetType, since, ttl time.Time, limit int,
	query func(*et.Event) (*dbt.Entity, any, error), detail *recordDetail) ownerTally {
	var t ownerTally
	sess := tmpl.Session
	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	ents, err := sess.DB().FindEntitiesByType(ctx, atype, since, ownerPassScan)
	cancel()
	if err != nil {
		return t
	}
	for _, ent := range ents {
		if sess.Ctx().Err() != nil {
			return t
		}
		if unregistered(ent.Asset) || rd.hasRegistration(sess, ent) ||
			support.AssetMonitoredWithinTTL(sess, ent, ownerPassSource, ttl) {
			continue
		}
		if t.asked >= limit {
			t.left++
			continue
		}
		t.asked++
		ev := &et.Event{Name: ent.Asset.Key(), Entity: ent, Session: sess, Dispatcher: tmpl.Dispatcher}
		rec, resp, err := query(ev)
		if err != nil {
			t.failed++
			sess.Log().Info("registration lookup failed", "asset", ent.Asset.Key(), "error", err.Error(),
				slog.Group("plugin", "name", rd.name, "handler", ownerPassSource.Name))
			continue
		}
		support.MarkAssetMonitored(sess, ent, ownerPassSource)
		support.MarkAssetMonitored(sess, ent, rd.source)
		if rec != nil {
			t.stored++
			rd.storeDetail(detail, sess, tmpl, rec, resp)
		}
	}
	return t
}

// storeDetail stores what a record's answer carries (its contacts, which
// name the owner, and servers) as the record's detail handler does, without
// the expansion policy: the pass is a lookup of owners.
func (rd *rdapPlugin) storeDetail(detail *recordDetail, sess et.Session, tmpl *et.Event, rec *dbt.Entity,
	resp any) {
	if detail == nil || resp == nil {
		return
	}
	_ = detail.check(&et.Event{Name: recordName(rec), Meta: resp, Entity: rec, Session: sess,
		Dispatcher: tmpl.Dispatcher})
}

// hasRegistration reports whether an asset is linked to a registration
// record.
func (rd *rdapPlugin) hasRegistration(sess et.Session, ent *dbt.Entity) bool {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()
	edges, err := sess.DB().OutgoingEdges(ctx, ent, time.Time{}, "registration")
	return err == nil && len(edges) > 0
}

// ownerPassDomains looks up the registration of the registered domains of
// the names the run stored outside its scope that have none, at most
// ownerPassDomains of them. The registered domain is stored as a name, its
// names below it are linked to it (node), and its record is looked up.
func (rd *rdapPlugin) ownerPassDomains(tmpl *et.Event, since, ttl time.Time) ownerTally {
	var t ownerTally
	sess := tmpl.Session
	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	ents, err := sess.DB().FindEntitiesByType(ctx, oam.FQDN, since, ownerPassScan)
	cancel()
	if err != nil {
		return t
	}

	// the registered domains outside the scope, with the names below each
	below := map[string][]*dbt.Entity{}
	var order []string
	for _, ent := range ents {
		fq, ok := ent.Asset.(*oamdns.FQDN)
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(fq.Name, "."))
		apex := amassdns.RegistrableDomain(name)
		// a reverse-lookup zone (in-addr.arpa, ip6.arpa) is no one's
		// registered domain: its address's registration is the netblock's
		if apex == "" || reverseZone(apex) {
			continue
		}
		if _, conf := sess.Scope().IsAssetInScope(&oamdns.FQDN{Name: apex}, 0); conf > 0 {
			continue
		}
		if _, seen := below[apex]; !seen {
			order = append(order, apex)
		}
		if name != apex {
			below[apex] = append(below[apex], ent)
		} else if below[apex] == nil {
			below[apex] = []*dbt.Entity{}
		}
	}

	for _, apex := range order {
		if sess.Ctx().Err() != nil {
			return t
		}
		ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
		apexEnt, err := support.CreateAsset(ctx, sess, &oamdns.FQDN{Name: apex}, rd.source)
		cancel()
		if err != nil || apexEnt == nil {
			continue
		}
		if rd.hasRegistration(sess, apexEnt) || support.AssetMonitoredWithinTTL(sess, apexEnt, ownerPassSource, ttl) {
			rd.linkBelow(sess, apexEnt, below[apex])
			continue
		}
		if t.asked >= ownerPassDomains {
			t.left++
			continue
		}
		t.asked++
		rd.linkBelow(sess, apexEnt, below[apex])
		ev := &et.Event{Name: apex, Entity: apexEnt, Session: sess, Dispatcher: tmpl.Dispatcher}
		rec, resp, err := rd.domain.query(ev, apex, apexEnt)
		if err != nil && noRDAPService(err) && tmpl.Dispatcher != nil {
			// the registry serves no RDAP (.edu, .de and others): WHOIS,
			// which answers the name as an event, is asked instead
			t.whois++
			_ = tmpl.Dispatcher.DispatchEvent(&et.Event{Name: apex, Entity: apexEnt, Session: sess})
			support.MarkAssetMonitored(sess, apexEnt, ownerPassSource)
			continue
		}
		if err != nil {
			t.failed++
			sess.Log().Info("registration lookup failed", "asset", apex, "error", err.Error(),
				slog.Group("plugin", "name", rd.name, "handler", ownerPassSource.Name))
			continue
		}
		support.MarkAssetMonitored(sess, apexEnt, ownerPassSource)
		support.MarkAssetMonitored(sess, apexEnt, rd.source)
		if rec != nil {
			t.stored++
			rd.storeDetail(rd.domrec, sess, tmpl, rec, resp)
		}
	}
	return t
}

// linkBelow links a registered domain to the names below it (node), the
// relation an owner search follows from a name to its domain's
// registration.
func (rd *rdapPlugin) linkBelow(sess et.Session, apex *dbt.Entity, names []*dbt.Entity) {
	for i, n := range names {
		if i >= 50 {
			return
		}
		ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
		_, _ = support.Relate(ctx, sess, apex, &general.SimpleRelation{Name: "node"}, n, rd.source)
		cancel()
	}
}

// documentationRanges are the address blocks set aside for examples (RFC
// 5737, RFC 3849), which no registry assigns either.
var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// unregistered reports whether an asset is a block of special-use addresses
// (private, loopback, link-local, documentation and the like), which no
// registry assigns to an owner, so no registry has a record of it to look up.
func unregistered(a oam.Asset) bool {
	nb, ok := a.(*oamnet.Netblock)
	if !ok || !nb.CIDR.IsValid() {
		return false
	}
	first := nb.CIDR.Masked().Addr()
	for _, doc := range documentationRanges {
		if doc.Contains(first) {
			return true
		}
	}
	return amassnet.InternalAddress(first)
}

// reverseZone reports whether a name is in a reverse-lookup zone.
func reverseZone(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return name == "arpa" || strings.HasSuffix(name, ".arpa")
}

// noRDAPService reports whether a lookup failed because the bootstrap
// registry names no RDAP server for the name's top-level domain, which is
// how the RDAP client says it (its message, as it carries no other mark).
func noRDAPService(err error) bool {
	return err != nil && strings.Contains(err.Error(), "No RDAP servers found")
}
