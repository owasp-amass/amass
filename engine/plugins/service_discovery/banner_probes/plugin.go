// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package banner_probes records the services in-scope addresses announce in
// the greeting a server sends on connection (SMTP, FTP, POP3, IMAP, NNTP,
// SSH, MySQL, VNC, Telnet), over TLS on the implicit TLS ports, during
// active enumeration. It also identifies a port that is open but not a web
// server: it listens for a greeting, tries a TLS handshake on a silent port,
// and then sends the hellos of hellos.json, the first message a client of a
// protocol sends, so a server that waits for its client names its protocol.
// No command that changes anything and no credential is ever sent.
package banner_probes

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/network"
)

type bannerProbing struct {
	name   string
	log    *slog.Logger
	source *et.Source
	cat    catalog
	hellos helloCatalog
}

// NewBannerProbing returns the greeting banner plugin.
func NewBannerProbing() et.Plugin {
	return &bannerProbing{
		name:   "Banner-Probes",
		source: &et.Source{Name: "Banner-Probes", Confidence: 100},
	}
}

func (bp *bannerProbing) Name() string {
	return bp.name
}

func (bp *bannerProbing) Start(r et.Registry) error {
	bp.log = r.Log().WithGroup("plugin").With("name", bp.name)

	cat, err := loadCatalog()
	if err != nil {
		return err
	}
	bp.cat = cat
	hellos, err := loadHellos()
	if err != nil {
		return err
	}
	bp.hellos = hellos

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       bp,
		Name:         bp.name + "-IPAddress-Interrogation",
		Position:     43,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.Service)},
		EventType:    oam.IPAddress,
		Probes:       true,
		Callback:     bp.check,
	}); err != nil {
		return err
	}

	bp.log.Info("Plugin started")
	return nil
}

func (bp *bannerProbing) Stop() {
	bp.log.Info("Plugin stopped")
}

func (bp *bannerProbing) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*network.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	if !e.Session.Config().Active {
		return nil
	}
	if reserved, _ := amassnet.IsReservedAddress(ip.Address.String()); reserved {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.Service), bp.name)
	if err != nil || since.IsZero() {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, bp.source, since) {
		return nil
	}
	// a swept address that shows no host is not probed (sweep_probes)
	if support.HoldSweptProbes(e) {
		return nil
	}

	var findings []*support.Finding
	greeted := bp.cat.probedPorts()
	ports := append(slices.Clone(greeted), bp.hellos.ports()...)
	for _, port := range support.ShufflePorts(support.ScopePorts(e.Session.Config(), ports,
		support.ReportedPorts(e)...)) {
		// a port only a hello lists is identified: listened to, then sent
		// its hellos, each connection paced as the greetings are
		if !slices.Contains(greeted, port) {
			findings = append(findings, identifyFindings(e, e.Entity, ip, port, bp.source)...)
			continue
		}

		// Space this host's probes so the session does not reach it with a
		// burst across ports; a stopped session ends the loop.
		if err := support.PaceProbe(e, ip.Address.String()); err != nil {
			break
		}

		findings = append(findings, bp.probe(e, e.Entity, ip, port)...)
	}

	support.MarkAssetMonitored(e.Session, e.Entity, bp.source)
	if len(findings) > 0 {
		support.ProcessAssetsWithSource(e, findings, bp.source, bp.name, bp.name+"-IPAddress-Interrogation")
	}
	return nil
}

// probe reads the greeting on ip's port and records the service it
// announces, with the certificate it presented on a TLS port.
func (bp *bannerProbing) probe(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int) []*support.Finding {
	// the probe takes the session's active route, with longer waits through a proxy
	base := e.Session.Config().ProbeTimeout()
	to := amassnet.ActiveTimeout(e.Session.Ctx(), base)
	dial := amassnet.NewActiveDialContext(base)
	addr := net.JoinHostPort(ip.Address.String(), strconv.Itoa(port))
	start := time.Now()
	h, err := listenFor(e.Session.Ctx(), func(ctx context.Context, network, address string) (net.Conn, error) {
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		return dial(ctx, network, address)
	}, addr, bp.cat.tlsPort(port), to, readTimeout)
	support.RecordProbe(e, addr, err, time.Since(start))
	if err != nil || len(h.data) == 0 {
		return nil
	}

	greeting := printable(h.data)
	p, ok := bp.cat.classify(port, latin1(h.data))
	if !ok {
		bp.log.Debug("unrecognized greeting", "address", addr, "greeting", greeting)
		return nil
	}

	return storeService(e, entity, ip, port, p.ServiceType, greeting, h.certs, bp.source)
}
