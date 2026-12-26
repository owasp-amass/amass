// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/resolve/utils"
)

type dnsReverse struct {
	name   string
	plugin *dnsPlugin
	// forward bounds the names asked to confirm PTR records (confirmForward)
	forward forwardChecks
}

type relRev struct {
	ipFQDN *dbt.Entity
	target *dbt.Entity
}

func NewReverse(p *dnsPlugin) *dnsReverse {
	return &dnsReverse{
		name:   p.name + "-Reverse",
		plugin: p,
	}
}

func (d *dnsReverse) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}

	addrstr := ip.Address.String()
	if reserved, _ := amassnet.IsReservedAddress(addrstr); reserved {
		return nil
	}

	reverse, err := dns.ReverseAddr(ip.Address.String())
	if err != nil {
		return nil
	}
	reverse = utils.RemoveLastDot(reverse)

	since, err := support.TTLStartTime(e.Session.Config(), "IPAddress", "FQDN", d.plugin.name)
	if err != nil {
		return err
	}

	var ptr *dbt.Entity
	src := d.plugin.source
	monitored := support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since)
	if monitored {
		ptr = d.lookupPTRAlias(e, reverse, since)
	} else {
		ptr = d.createPTRAlias(e, reverse, e.Entity)
	}
	if ptr == nil {
		return nil
	}

	var rev []*relRev
	if monitored {
		rev = append(rev, d.lookup(e, ptr, since)...)
	} else {
		rev = append(rev, d.query(e, addrstr, ptr)...)
		support.MarkAssetMonitored(e.Session, ptr, src)
	}
	d.confirmForward(e, ip, rev)

	if len(rev) > 0 {
		support.AddDNSRecordType(e, int(dns.TypePTR))
		d.process(e, rev)

		var size int
		if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf > 0 {
			size = d.plugin.secondSweepSize
			if e.Session.Config().Active {
				size = d.plugin.maxSweepSize
			}
		}
		if size > 0 {
			support.BudgetedSweep(e, ip, src, size, support.SubmitSwept)
		}
	}
	return nil
}

func (d *dnsReverse) lookup(e *et.Event, fqdn *dbt.Entity, since time.Time) []*relRev {
	var rev []*relRev

	if _, ok := fqdn.Asset.(*oamdns.FQDN); !ok {
		return rev
	}

	if assets := d.plugin.lookupWithinTTL(e.Session, fqdn, oam.FQDN, since, d.plugin.source, oam.BasicDNSRelation, 12); len(assets) > 0 {
		for _, a := range assets {
			rev = append(rev, &relRev{ipFQDN: fqdn, target: a})
		}
	}

	return rev
}

func (d *dnsReverse) query(e *et.Event, ipstr string, ptr *dbt.Entity) []*relRev {
	var rev []*relRev

	if rr, err := support.PerformQuery(e.Session.Ctx(), ipstr, dns.TypePTR); err == nil {
		if records := d.store(e, ptr, rr); len(records) > 0 {
			rev = append(rev, records...)
		}
	} else if err == support.ErrFailedMaxDNSAttempts {
		if name, derr := dns.ReverseAddr(ipstr); derr == nil {
			e.Session.Log().Warn("DNS query failed after the last attempt", "fqdn", name, "type", "PTR",
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		}
	}
	return rev
}

func (d *dnsReverse) store(e *et.Event, ptr *dbt.Entity, rr []dns.RR) []*relRev {
	var rev []*relRev

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	// additional validation of the PTR record
	for _, record := range rr {
		if record.Header().Rrtype != dns.TypePTR {
			continue
		}

		data := strings.ToLower(strings.TrimSpace((record.(*dns.PTR)).Ptr))
		name := support.ScrapeSubdomainNames(data)
		if len(name) != 1 {
			continue
		}

		if t, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name[0]}, d.plugin.source); err == nil && t != nil {
			if _, err := support.Relate(ctx, e.Session, ptr, &oamdns.BasicDNSRelation{
				Name: "dns_record",
				Header: oamdns.RRHeader{
					RRType: int(record.Header().Rrtype),
					Class:  int(record.Header().Class),
					TTL:    int(record.Header().Ttl),
				},
			}, t, d.plugin.source); err == nil {
				rev = append(rev, &relRev{ipFQDN: ptr, target: t})
			}
		} else {
			e.Session.Log().Error("failed to store the name a PTR record gave", "name", name[0], "error", err,
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		}
	}

	return rev
}

func (d *dnsReverse) lookupPTRAlias(e *et.Event, name string, since time.Time) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 3*time.Second)
	defer cancel()

	if ents, err := e.Session.DB().FindEntitiesByContent(ctx, oam.FQDN, since, 1, dbt.ContentFilters{
		"name": name,
	}); err == nil && len(ents) == 1 {
		return ents[0]
	}

	return nil
}

func (d *dnsReverse) createPTRAlias(e *et.Event, name string, ip *dbt.Entity) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 5*time.Second)
	defer cancel()

	ptr, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name}, d.plugin.source)
	if err != nil || ptr == nil {
		return nil
	}
	if _, err := support.Relate(ctx, e.Session, ip, &general.SimpleRelation{Name: "ptr_record"}, ptr,
		d.plugin.source); err != nil {
		// the address is not stored: a swept address nothing answered for
		// is removed, and this lookup came after. An alias nothing else
		// refers to is not kept, and is not looked up.
		in, _ := e.Session.DB().IncomingEdges(ctx, ptr, time.Time{})
		out, _ := e.Session.DB().OutgoingEdges(ctx, ptr, time.Time{})
		if len(in) == 0 && len(out) == 0 {
			_ = support.DeleteEntity(ctx, e.Session, ptr.ID)
		}
		return nil
	}

	_ = e.Dispatcher.DispatchEvent(&et.Event{
		Name:    ptr.Asset.Key(),
		Entity:  ptr,
		Session: e.Session,
	})

	e.Session.Log().Info("relationship discovered", "from", ip.Asset.Key(), "relation", "ptr_record",
		"to", ptr.Asset.Key(), slog.Group("plugin", "name", d.plugin.name, "handler", d.name))

	return ptr
}

func (d *dnsReverse) process(e *et.Event, rev []*relRev) {
	for _, r := range rev {
		ip, valid := r.ipFQDN.Asset.(*oamdns.FQDN)
		if !valid {
			continue
		}

		target, valid := r.target.Asset.(*oamdns.FQDN)
		if !valid {
			continue
		}

		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    target.Name,
			Entity:  r.target,
			Session: e.Session,
		})

		e.Session.Log().Info("relationship discovered", "from", ip.Name, "relation", "dns_record",
			"to", target.Name, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}
