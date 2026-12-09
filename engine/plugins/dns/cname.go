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
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/resolve/utils"
)

type dnsCNAME struct {
	name   string
	plugin *dnsPlugin
	source *et.Source
}

type relAlias struct {
	alias  *dbt.Entity
	target *dbt.Entity
}

func newCNAME(p *dnsPlugin) *dnsCNAME {
	name := p.name + "-CNAME"
	return &dnsCNAME{name: name, plugin: p, source: &et.Source{Name: name, Confidence: 100}}
}

func (d *dnsCNAME) check(e *et.Event) error {
	_, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	since, err := support.TTLStartTime(e.Session.Config(), "FQDN", "FQDN", d.plugin.name)
	if err != nil {
		return err
	}

	var alias []*relAlias
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		alias = append(alias, d.lookup(e, e.Entity, since)...)
	} else {
		alias = append(alias, d.query(e, e.Entity)...)
	}

	if len(alias) > 0 {
		d.process(e, alias)
		support.AddDNSRecordType(e, int(dns.TypeCNAME))
	}
	return nil
}

func (d *dnsCNAME) lookup(e *et.Event, fqdn *dbt.Entity, since time.Time) []*relAlias {
	var alias []*relAlias

	n, ok := fqdn.Asset.(*oamdns.FQDN)
	if !ok || n == nil {
		return alias
	}

	if assets := d.plugin.lookupWithinTTL(e.Session, fqdn, oam.FQDN, since, d.source, oam.BasicDNSRelation, 5); len(assets) > 0 {
		for _, a := range assets {
			alias = append(alias, &relAlias{alias: fqdn, target: a})
		}
	}
	return alias
}

func (d *dnsCNAME) query(e *et.Event, name *dbt.Entity) []*relAlias {
	var alias []*relAlias

	fqdn := name.Asset.(*oamdns.FQDN)
	qfn := support.PerformQuery
	if fm, ok := e.Meta.(*support.FQDNMeta); ok && fm.FromRecord {
		qfn = support.PerformQueryNoWildcard
	}
	if rr, err := qfn(e.Session.Ctx(), fqdn.Name, dns.TypeCNAME); err == nil {
		if records := d.store(e, name, rr); len(records) > 0 {
			alias = append(alias, records...)
			support.MarkAssetMonitored(e.Session, name, d.source)
		}
	} else if err == support.ErrFailedMaxDNSAttempts {
		e.Session.Log().Warn("DNS query failed after the last attempt", "fqdn", fqdn.Name, "type", "CNAME",
			slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}

	return alias
}

func (d *dnsCNAME) store(e *et.Event, fqdn *dbt.Entity, rr []dns.RR) []*relAlias {
	var alias []*relAlias

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	for _, record := range rr {
		if record.Header().Rrtype != dns.TypeCNAME {
			continue
		}

		data := strings.ToLower(strings.TrimSpace((record.(*dns.CNAME)).Target))
		name := utils.RemoveLastDot(data)
		if cname, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name}, d.source); err == nil && cname != nil {
			if _, err := support.Relate(ctx, e.Session, fqdn, &oamdns.BasicDNSRelation{
				Name: "dns_record",
				Header: oamdns.RRHeader{
					RRType: int(record.Header().Rrtype),
					Class:  int(record.Header().Class),
					TTL:    int(record.Header().Ttl),
				},
			}, cname, d.source); err == nil {
				alias = append(alias, &relAlias{alias: fqdn, target: cname})
			}
			linkServiceAccount(e, fqdn, semantics.DNSAccountCNAME, name, d.source, d.plugin.name)
		}
	}

	return alias
}

func (d *dnsCNAME) process(e *et.Event, alias []*relAlias) {
	for _, a := range alias {
		target := a.target.Asset.(*oamdns.FQDN)

		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    target.Name,
			Entity:  a.target,
			Meta:    &support.FQDNMeta{FromRecord: true},
			Session: e.Session,
		})

		e.Session.Log().Info("relationship discovered", "from", d.plugin.source.Name, "relation",
			"cname_record", "to", target.Name, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}
