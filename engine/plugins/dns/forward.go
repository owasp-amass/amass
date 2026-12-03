// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/net/publicsuffix"
)

// maxForwardChecks bounds, in one session, the names of one registered
// domain that are asked for their address to confirm a PTR record: a few
// confirmed hosts say as much about a domain as a thousand.
const maxForwardChecks = 5

// forwardChecks counts those names, by session and registered domain.
type forwardChecks struct {
	mu     sync.Mutex
	counts map[string]map[string]int
}

// take reports whether one more name of the domain may be asked in the
// session, and counts it. A session's counts are dropped when it ends.
func (f *forwardChecks) take(sess et.Session, domain string) bool {
	id := sess.ID().String()

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.counts == nil {
		f.counts = make(map[string]map[string]int)
	}
	asked := f.counts[id]
	if asked == nil {
		asked = make(map[string]int)
		f.counts[id] = asked
		context.AfterFunc(sess.Ctx(), func() {
			f.mu.Lock()
			delete(f.counts, id)
			f.mu.Unlock()
		})
	}
	if asked[domain] >= maxForwardChecks {
		return false
	}
	asked[domain]++
	return true
}

// confirmForward completes the reverse lookup of an address in scope: for
// each host its PTR records name outside the scope, it asks for the host's
// own address record, and stores the record when it points back at the
// address (forward-confirmed reverse DNS). A PTR record is the address
// holder's word for what the address is called; the address record is the
// word of whoever runs the name's zone. Stored together they tie the
// name's domain to the address space, which the related-domains lens reads
// (lens.reverseDNSPivot). Names in scope are resolved by the IP handler,
// and an address out of scope says nothing about the scope, so neither is
// asked about here; nor is a host whose record to the address is stored
// already. The name's other addresses are not stored. It runs for PTR
// records read from the database within their TTL too, so the records an
// earlier session stored are confirmed as well.
func (d *dnsReverse) confirmForward(e *et.Event, ip *oamnet.IPAddress, rev []*relRev) {
	if len(rev) == 0 {
		return
	}
	if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf <= 0 {
		return
	}

	qtype := dns.TypeA
	if !ip.Address.Unmap().Is4() {
		qtype = dns.TypeAAAA
	}
	for _, r := range rev {
		host, ok := r.target.Asset.(*oamdns.FQDN)
		if !ok {
			continue
		}
		if _, conf := e.Session.Scope().IsAssetInScope(host, 0); conf > 0 {
			continue
		}
		domain, err := publicsuffix.EffectiveTLDPlusOne(host.Name)
		if err != nil || d.confirmed(e, r.target) || !d.forward.take(e.Session, domain) {
			continue
		}

		rr, err := support.PerformQuery(e.Session.Ctx(), host.Name, qtype)
		if err != nil {
			continue
		}
		if d.storeForward(e, ip, r.target, rr) {
			e.Session.Log().Info("reverse DNS confirmed by the name's address record", "address", ip.Address.String(),
				"name", host.Name, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		}
	}
}

// confirmed reports whether the host's address record to the event's
// address is stored.
func (d *dnsReverse) confirmed(e *et.Event, host *dbt.Entity) bool {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := e.Session.DB().OutgoingEdges(ctx, host, time.Time{}, "dns_record")
	if err != nil {
		return false
	}
	for _, edge := range edges {
		if edge.ToEntity != nil && edge.ToEntity.ID == e.Entity.ID {
			return true
		}
	}
	return false
}

// storeForward stores the address record among rr that points at the
// event's address, as the host's dns_record to it, and reports whether
// there was one.
func (d *dnsReverse) storeForward(e *et.Event, ip *oamnet.IPAddress, host *dbt.Entity, rr []dns.RR) bool {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	for _, record := range rr {
		var got net.IP
		switch rec := record.(type) {
		case *dns.A:
			got = rec.A
		case *dns.AAAA:
			got = rec.AAAA
		default:
			continue
		}
		if addr, ok := amassnet.IPToAddr(got); !ok || addr.Unmap() != ip.Address.Unmap() {
			continue
		}

		_, err := support.Relate(ctx, e.Session, host, &oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: int(record.Header().Rrtype),
				Class:  int(record.Header().Class),
				TTL:    int(record.Header().Ttl),
			},
		}, e.Entity, d.plugin.source)
		return err == nil
	}
	return false
}
