// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/service_discovery/banner_probes"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
)

type ipaddrEndpoint struct {
	name   string
	plugin *httpProbing
}

func (r *ipaddrEndpoint) Name() string {
	return r.name
}

func (r *ipaddrEndpoint) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*network.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}

	if !e.Session.Config().Active {
		return nil
	}

	addrstr := ip.Address.String()
	if reserved, _ := amassnet.IsReservedAddress(addrstr); reserved {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.Service), r.name)
	if err != nil || since.IsZero() {
		return err
	}

	src := r.plugin.source
	var findings []*support.Finding
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		findings = append(findings, r.lookup(e, e.Entity, since)...)
	} else if !support.HoldSweptProbes(e) {
		// a swept address that shows no host is not probed (sweep_probes)
		findings = append(findings, r.query(e, e.Entity)...)
		support.MarkAssetMonitored(e.Session, e.Entity, src)
	}

	if len(findings) > 0 {
		r.process(e, findings)
	}
	return nil
}

func (r *ipaddrEndpoint) lookup(e *et.Event, ip *dbt.Entity, since time.Time) []*support.Finding {
	var findings []*support.Finding

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	if edges, err := e.Session.DB().OutgoingEdges(ctx, ip, since); err == nil && len(edges) > 0 {
		// the ends of its other relations are not read
		edges = slices.DeleteFunc(edges, func(edge *dbt.Edge) bool {
			_, ok := edge.Relation.(*general.PortRelation)
			return !ok
		})
		for edge, srv := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, false) {
			// only the services this plugin found count
			if srv.Asset.AssetType() != oam.Service ||
				!support.Sourced(ctx, e.Session, edge, since, r.plugin.source) {
				continue
			}
			findings = append(findings, &support.Finding{
				From:     ip,
				FromName: ip.Asset.Key(),
				To:       srv,
				ToName:   srv.Asset.Key(),
				Rel:      edge.Relation,
			})
		}
	}
	return findings
}

func (r *ipaddrEndpoint) query(e *et.Event, ipaddr *dbt.Entity) []*support.Finding {
	var findings []*support.Finding

	var count int
	ports := support.ShufflePorts(support.HTTPPorts(e.Session.Config(), support.ReportedPorts(e)...))
	fch := make(chan []*support.Finding, len(ports))
	for _, port := range ports {
		count++
		go func() {
			defer support.Guard(e.Session, "HTTP probe of an address", func() { fch <- nil })
			r.probeOnePort(e, ipaddr, port, fch)
		}()
	}

	for range count {
		if results := <-fch; len(results) > 0 {
			findings = append(findings, results...)
		}
	}

	return findings
}

func (r *ipaddrEndpoint) probeOnePort(e *et.Event, ipaddr *dbt.Entity, port int, ch chan []*support.Finding) {
	ip := ipaddr.Asset.(*network.IPAddress)

	// Space this host's probes so its ports are not all reached at once; a
	// stopped session returns no finding for this port.
	if err := support.PaceProbe(e, ip.Address.String()); err != nil {
		ch <- nil
		return
	}

	a := ip.Address.String()
	if ip.Type == "IPv6" {
		a = "[" + a + "]"
	}
	addr := a + ":" + strconv.Itoa(port)

	proto := "https"
	if port == 80 || port == 8080 {
		proto = "http"
	}

	findings, err := r.plugin.queryPort(e, ipaddr, proto+"://"+addr, port)
	// a port that took the connection but is not a web server is
	// identified by its greeting, or as TLS
	if len(findings) == 0 && reachedNonWeb(err) {
		banner_probes.IdentifyPort(e, ipaddr, ip, port)
	}
	ch <- findings
}

func (r *ipaddrEndpoint) process(e *et.Event, findings []*support.Finding) {
	support.ProcessAssetsWithSource(e, findings, r.plugin.source, r.plugin.name, r.name)
}
