// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/resolve/utils"
)

// authPort is the TCP port a name server is asked on directly.
const authPort = "53"

// dnsCandidate examines the zone of a candidate domain: one the horizontal
// expansion left for review and the scope marked as examined
// (et.StandingExamined). The handler that reads a zone in scope also tries
// zone transfers and service names, and never runs on a candidate. This one
// asks only what shows who runs the zone and its mail: its SOA record, its
// name servers, its mail exchangers, its SPF record with the include tree,
// and its DMARC policy, through the session's resolvers, and then, of each
// of those name servers that is in scope, whether it answers for the zone
// with authority. Nothing is sent to a host of the candidate.
type dnsCandidate struct {
	name   string
	plugin *dnsPlugin
	source *et.Source
	// ask reports whether the name server at an address (host:port)
	// answers for a zone with authority. A field so that tests can answer.
	ask func(ctx context.Context, zone, addr string) bool
}

func newCandidate(p *dnsPlugin) *dnsCandidate {
	name := p.name + "-Candidate"
	return &dnsCandidate{name: name, plugin: p, source: &et.Source{Name: name, Confidence: 100},
		ask: answersWithAuthority}
}

func (d *dnsCandidate) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	// only the registered domain of a candidate under examination
	if e.Session.Scope().Standing(fqdn) != et.StandingExamined || amassdns.RegistrableDomain(fqdn.Name) != fqdn.Name {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), "FQDN", "FQDN", d.plugin.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, d.source)

	d.examine(e, fqdn.Name)
	return nil
}

// examine asks about the candidate's zone and stores what answers.
func (d *dnsCandidate) examine(e *et.Event, zone string) {
	apex, subs := e.Entity, d.plugin.subs
	// the zone's primary server and its administrator's mailbox
	subs.querySOA(e, apex, zone)

	// its delegation, as the zone itself gives it
	var servers []string
	if rr, err := support.PerformQuery(e.Session.Ctx(), zone, dns.TypeNS); err == nil {
		subs.store(e, zone, rr)
		for _, r := range rr {
			if ns, ok := r.(*dns.NS); ok {
				if s := strings.ToLower(utils.RemoveLastDot(ns.Ns)); s != "" && !slices.Contains(servers, s) {
					servers = append(servers, s)
				}
			}
		}
	}

	// its mail: where it is received, who may send it, where reports go
	if rr, err := support.PerformQuery(e.Session.Ctx(), zone, dns.TypeMX); err == nil {
		subs.store(e, zone, rr)
	}
	subs.storeSPFEdges(e, apex, zone)
	d.queryDMARC(e, apex, zone)
	d.askOwnServers(e, apex, zone, servers)
	e.Session.Log().Info("candidate zone examined", "zone", zone, "name_servers", len(servers),
		slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	// whoever weighs the candidate is told, so that what was learned counts
	// now and not at the next scheduled run
	support.CandidateEvidenceStored(e.Session, zone)
}

// queryDMARC asks for the candidate's DMARC policy, and stores it with the
// domains its reports go to, as the zone handler does for a zone in scope.
func (d *dnsCandidate) queryDMARC(e *et.Event, apex *dbt.Entity, zone string) {
	name := "_dmarc." + zone
	rr, err := support.PerformQueryNoWildcard(e.Session.Ctx(), name, dns.TypeTXT)
	if err != nil || !slices.ContainsFunc(rr, isDMARCRecord) {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 5*time.Second)
	fqdn, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: name}, d.plugin.txt.source)
	cancel()
	if err != nil || fqdn == nil {
		return
	}

	d.plugin.txt.store(e, fqdn, rr)
	support.MarkAssetMonitored(e.Session, fqdn, d.plugin.txt.source)
	d.plugin.subs.linkBelow(e, apex, fqdn)
	d.plugin.subs.storeDMARCEdges(e, apex, rr)
}

// askOwnServers asks each of the zone's name servers that is in scope, a
// server of the organization's, whether it answers for the zone with
// authority, and records on the zone's apex each one that does
// (graph.ZoneAnsweredByProp). Anyone can delegate a domain to someone
// else's name servers; only their operator can make them answer for it.
func (d *dnsCandidate) askOwnServers(e *et.Event, apex *dbt.Entity, zone string, servers []string) {
	for _, server := range servers {
		if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: server}, 0); conf == 0 {
			continue
		}

		answered := slices.ContainsFunc(d.addresses(e, server), func(addr string) bool {
			return d.ask(e.Session.Ctx(), zone, net.JoinHostPort(addr, authPort))
		})
		if answered {
			ctx, cancel := context.WithTimeout(e.Session.Ctx(), 5*time.Second)
			support.AddProperty(ctx, e.Session, apex, graph.ZoneAnsweredByProp, server, d.source)
			cancel()
		}
		e.Session.Log().Info("name server asked about a candidate zone", "zone", zone, "name_server", server,
			"authoritative", answered, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}

// addresses are the addresses of a name server, from the session's
// resolvers.
func (d *dnsCandidate) addresses(e *et.Event, server string) []string {
	var addrs []string
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		rr, err := support.PerformQueryNoWildcard(e.Session.Ctx(), server, t)
		if err != nil {
			continue
		}
		for _, r := range rr {
			switch v := r.(type) {
			case *dns.A:
				addrs = append(addrs, v.A.String())
			case *dns.AAAA:
				addrs = append(addrs, v.AAAA.String())
			}
		}
	}
	return addrs
}

// answersWithAuthority asks the name server at dialAddr (host:port), over
// TCP and without recursion, for the zone's SOA record, and reports whether
// it answered with the record and the authoritative flag: the server holds
// the zone. A server that refuses, recurses or does not answer does not.
// The question takes the session's active route, as any packet sent to a
// host in scope does.
func answersWithAuthority(ctx context.Context, zone, dialAddr string) bool {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(zone), dns.TypeSOA)
	m.RecursionDesired = false

	c, err := amassnet.NewActiveDialContext(5*time.Second)(ctx, "tcp", dialAddr)
	if err != nil {
		return false
	}
	co := &dns.Conn{Conn: c}
	defer func() { _ = co.Close() }()
	_ = c.SetDeadline(time.Now().Add(amassnet.ActiveTimeout(ctx, 10*time.Second)))

	if err := co.WriteMsg(m); err != nil {
		return false
	}
	r, err := co.ReadMsg()
	if err != nil || r == nil || r.Id != m.Id || r.Rcode != dns.RcodeSuccess || !r.Authoritative {
		return false
	}
	return slices.ContainsFunc(r.Answer, func(rr dns.RR) bool {
		_, ok := rr.(*dns.SOA)
		return ok && strings.EqualFold(rr.Header().Name, dns.Fqdn(zone))
	})
}
