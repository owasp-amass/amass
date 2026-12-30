// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

type dnsIP struct {
	name    string
	queries []uint16
	plugin  *dnsPlugin
	source  *et.Source
}

type relIP struct {
	rtype string
	ip    *dbt.Entity
}

func newIP(p *dnsPlugin) *dnsIP {
	name := p.name + "-IP"
	return &dnsIP{name: name, queries: []uint16{dns.TypeA, dns.TypeAAAA}, plugin: p,
		source: &et.Source{Name: name, Confidence: 100}}
}

func (d *dnsIP) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if support.HasDNSRecordType(e, int(dns.TypeCNAME)) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), "FQDN", "IPAddress", d.plugin.name)
	if err != nil {
		return err
	}

	var ips []*relIP
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		ips = append(ips, d.lookup(e, e.Entity, since)...)
	} else {
		ips = append(ips, d.query(e, e.Entity)...)
	}

	if len(ips) > 0 {
		d.process(e, fqdn.Name, ips)

		for _, v := range ips {
			ip, ok := v.ip.Asset.(*oamnet.IPAddress)
			if !ok || ip == nil {
				continue
			}

			var size int
			if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf > 0 {
				size = d.plugin.secondSweepSize
				if e.Session.Config().Active {
					size = d.plugin.maxSweepSize
				}
			} else if _, conf2 := e.Session.Scope().IsAssetInScope(fqdn, 0); conf2 > 0 {
				size = d.plugin.firstSweepSize
			}
			if size > 0 {
				support.BudgetedSweep(e, ip, d.source, size, support.SubmitSwept)
			}
		}
	}
	return nil
}

func (d *dnsIP) lookup(e *et.Event, fqdn *dbt.Entity, since time.Time) []*relIP {
	var ips []*relIP

	if assets := d.plugin.lookupWithinTTL(e.Session, fqdn, oam.IPAddress, since, d.source, oam.BasicDNSRelation, 1, 28); len(assets) > 0 {
		for _, a := range assets {
			ips = append(ips, &relIP{rtype: "dns_record", ip: a})
		}
	}

	return ips
}

func (d *dnsIP) query(e *et.Event, name *dbt.Entity) []*relIP {
	var ips []*relIP

	fqdn, valid := name.Asset.(*oamdns.FQDN)
	if !valid {
		return ips
	}

	qfn := support.PerformQuery
	if fm, ok := e.Meta.(*support.FQDNMeta); ok && fm.FromRecord {
		qfn = support.PerformQueryNoWildcard
	}
	for _, qtype := range d.queries {
		if rr, err := qfn(e.Session.Ctx(), fqdn.Name, qtype); err == nil {
			if records := d.store(e, name, rr); len(records) > 0 {
				ips = append(ips, records...)
				support.MarkAssetMonitored(e.Session, name, d.source)
			}
		} else if err == support.ErrFailedMaxDNSAttempts {
			e.Session.Log().Warn("DNS query failed after the last attempt", "fqdn", fqdn.Name, "type", dns.TypeToString[qtype],
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
		}
	}

	return ips
}

func (d *dnsIP) store(e *et.Event, fqdn *dbt.Entity, rr []dns.RR) []*relIP {
	var ips []*relIP

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	for _, record := range rr {
		var ip net.IP
		var ipType string

		switch record.Header().Rrtype {
		case dns.TypeA:
			ipType = "IPv4"
			ip = (record.(*dns.A)).A
		case dns.TypeAAAA:
			ipType = "IPv6"
			ip = (record.(*dns.AAAA)).AAAA
		default:
			continue
		}

		addr, valid := amassnet.IPToAddr(ip)
		if !valid {
			continue
		}
		// a name answered with 0.0.0.0 or :: (blocked or parked) names no
		// host, and the Asset Database refuses the address
		if addr.IsUnspecified() {
			e.Session.Log().Debug("unspecified address in a DNS answer", "fqdn", fqdn.Asset.Key(),
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
			continue
		}

		ipaddr, err := support.CreateAsset(ctx, e.Session, &oamnet.IPAddress{
			Address: addr,
			Type:    ipType,
		}, d.source)
		if err != nil || ipaddr == nil {
			e.Session.Log().Error("the IP address was not stored", "address", addr.String(), "error", err,
				slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
			continue
		}

		if _, err := support.Relate(ctx, e.Session, fqdn, &oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: int(record.Header().Rrtype),
				Class:  int(record.Header().Class),
				TTL:    int(record.Header().Ttl),
			},
		}, ipaddr, d.source); err == nil {
			ips = append(ips, &relIP{rtype: "dns_record", ip: ipaddr})
		}
	}

	return ips
}

func (d *dnsIP) process(e *et.Event, name string, addrs []*relIP) {
	for _, a := range addrs {
		ip, valid := a.ip.Asset.(*oamnet.IPAddress)
		if !valid {
			continue
		}

		switch ip.Type {
		case "IPv4":
			support.AddDNSRecordType(e, int(dns.TypeA))
		case "IPv6":
			support.AddDNSRecordType(e, int(dns.TypeAAAA))
		}

		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    ip.Address.String(),
			Entity:  a.ip,
			Session: e.Session,
		})
		// a sweep may have reached the address before it had this name
		support.LookAgainAtSwept(e, a.ip)

		e.Session.Log().Info("relationship discovered", "from", name, "relation", a.rtype,
			"to", ip.Address.String(), slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}
