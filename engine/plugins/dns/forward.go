// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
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
// session, and counts it. first is true for the first name it refuses, so
// that the limit is logged once for a domain. A session's counts are
// dropped when it ends.
func (f *forwardChecks) take(sess et.Session, domain string) (more, first bool) {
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
	n := asked[domain]
	if n > maxForwardChecks {
		return false, false
	}
	asked[domain] = n + 1
	return n < maxForwardChecks, n == maxForwardChecks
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
// already; nor a name no registry holds (host.corp, a bare internal
// label), which has no zone in the public DNS to ask. The name's other
// addresses are not stored. The PTR record named the host, so it is not a
// guess, and a wildcard in its zone answers for it as any other record
// would. Each check that was made is logged with how it ended. It runs for
// PTR records read from the database within their TTL too, so the records
// an earlier session stored are confirmed as well.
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
		domain := amassdns.RegistrableDomain(host.Name)
		if domain == "" || d.confirmed(e, r.target) {
			continue
		}
		if more, first := d.forward.take(e.Session, domain); !more {
			if first {
				e.Session.Log().Info("reverse DNS forward checks reached the limit for a domain", "domain", domain,
					"limit", maxForwardChecks, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
			}
			continue
		}

		rr, err := support.PerformQueryNoWildcard(e.Session.Ctx(), host.Name, qtype)
		if err != nil {
			d.unconfirmed(e, ip, host.Name, "the lookup of the name's address failed", "error", err.Error())
			continue
		}
		record, addrs := pointsBack(ip, rr)
		if record == nil {
			d.unconfirmed(e, ip, host.Name, "the name's address is another one", "addresses",
				strings.Join(addrs[:min(len(addrs), 5)], " "))
			continue
		}
		if err := d.storeForward(e, r.target, record); err != nil {
			d.unconfirmed(e, ip, host.Name, "the name's address record could not be stored", "error", err.Error())
			continue
		}
		e.Session.Log().Info("reverse DNS confirmed by the name's address record", "address", ip.Address.String(),
			"name", host.Name, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}

// unconfirmed logs a forward check that did not confirm the PTR record of
// the address, and why: without the line, a domain left for review on its
// reverse DNS alone does not say whether its own zone was asked.
func (d *dnsReverse) unconfirmed(e *et.Event, ip *oamnet.IPAddress, name, reason string, attrs ...any) {
	attrs = append([]any{"address", ip.Address.String(), "name", name, "reason", reason}, attrs...)
	e.Session.Log().Info("reverse DNS not confirmed by the name's address record",
		append(attrs, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))...)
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

// pointsBack returns the address record among rr that holds ip, or nil,
// and the addresses all the address records hold.
func pointsBack(ip *oamnet.IPAddress, rr []dns.RR) (dns.RR, []string) {
	var back dns.RR
	var addrs []string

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

		addr, ok := amassnet.IPToAddr(got)
		if !ok {
			continue
		}
		addrs = append(addrs, addr.Unmap().String())
		if back == nil && addr.Unmap() == ip.Address.Unmap() {
			back = record
		}
	}
	return back, addrs
}

// storeForward stores record, the host's address record that points at the
// event's address, as the host's dns_record to it.
func (d *dnsReverse) storeForward(e *et.Event, host *dbt.Entity, record dns.RR) error {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	_, err := support.Relate(ctx, e.Session, host, &oamdns.BasicDNSRelation{
		Name: "dns_record",
		Header: oamdns.RRHeader{
			RRType: int(record.Header().Rrtype),
			Class:  int(record.Header().Class),
			TTL:    int(record.Header().Ttl),
		},
	}, e.Entity, d.plugin.source)
	return err
}
