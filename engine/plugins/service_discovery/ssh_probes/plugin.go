// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ssh_probes records the SSH host keys of in-scope addresses during
// active enumeration. It completes only the key exchange, never
// authentication: no user name or credential is ever sent.
package ssh_probes

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
)

// sshPorts are the ports probed for SSH when scope.ports lists them.
var sshPorts = []int{22}

func init() { support.ClaimPorts("ssh", sshPorts...) }

type sshProbing struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	summary *support.Tallies
	// dial returns how a probe connects: on the session's active route,
	// through the engine's probe gate
	dial func(time.Duration) amassnet.DialContext
}

// NewSSHProbing returns the SSH host key plugin.
func NewSSHProbing() et.Plugin {
	sp := &sshProbing{
		name:   "SSH-Probes",
		source: &et.Source{Name: "SSH-Probes", Confidence: 100},
		dial:   amassnet.NewActiveDialContext,
	}
	// a session's summary is logged when it ends, so a run shows whether SSH
	// probing ran and why addresses got no host key
	sp.summary = support.NewTallies(int(outcomeCount), func() *slog.Logger { return sp.log },
		func(counts []int) (string, []any) { return summary([outcomeCount]int(counts)) })
	return sp
}

func (sp *sshProbing) Name() string {
	return sp.name
}

func (sp *sshProbing) Start(r et.Registry) error {
	sp.log = r.Log().WithGroup("plugin").With("name", sp.name)
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       sp,
		Name:         sp.name + "-IPAddress-Interrogation",
		Position:     43,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.Service)},
		EventType:    oam.IPAddress,
		Probes:       true,
		Callback:     sp.check,
	}); err != nil {
		return err
	}

	sp.log.Info("Plugin started")
	return nil
}

func (sp *sshProbing) Stop() {
	sp.summary.FlushAll()
	sp.log.Info("Plugin stopped")
}

func (sp *sshProbing) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*network.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	if !e.Session.Config().Active {
		sp.summary.Record(e.Session, int(outcomePassive))
		return nil
	}
	if reserved, _ := amassnet.IsReservedAddress(ip.Address.String()); reserved {
		sp.summary.Record(e.Session, int(outcomeReserved))
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.Service), sp.name)
	if err != nil || since.IsZero() {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, sp.source, since) {
		sp.summary.Record(e.Session, int(outcomeAlreadyProbed))
		return nil
	}
	if support.HoldSweptProbes(e) {
		sp.summary.Record(e.Session, int(outcomeHeld))
		return nil
	}

	var findings []*support.Finding
	for _, port := range support.ShufflePorts(support.ScopePorts(e.Session.Config(), sshPorts,
		support.ReportedPorts(e)...)) {
		// Space this host's probes so the session does not reach it with a
		// burst across ports; a stopped session ends the loop.
		if err := support.PaceProbe(e, ip.Address.String()); err != nil {
			break
		}

		f, o := sp.probe(e, e.Entity, ip, port)
		if f != nil {
			findings = append(findings, f)
		}
		sp.summary.Record(e.Session, int(o))
	}

	support.MarkAssetMonitored(e.Session, e.Entity, sp.source)
	if len(findings) > 0 {
		support.ProcessAssetsWithSource(e, findings, sp.source, sp.name, sp.name+"-IPAddress-Interrogation")
	}
	return nil
}

// probe records the SSH service on ip's port with its banner and host keys,
// and returns what happened for the session summary.
func (sp *sshProbing) probe(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int) (*support.Finding, outcome) {
	// the probe takes the session's active route, with longer waits through a proxy
	base := e.Session.Config().ProbeTimeout()
	to := amassnet.ActiveTimeout(e.Session.Ctx(), base)
	dial := sp.dial(base)
	addr := net.JoinHostPort(ip.Address.String(), strconv.Itoa(port))
	start := time.Now()
	banner, keys, err := hostKeys(e.Session.Ctx(), func(ctx context.Context, network, address string) (net.Conn, error) {
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		return dial(ctx, network, address)
	}, addr, to)
	support.RecordProbe(e, addr, err, time.Since(start))
	if err != nil || len(keys) == 0 {
		return nil, probeOutcome(banner, err)
	}

	serv := support.ServiceWithIdentifier(ip.Address.String(), "tcp", port)
	serv.Type = "ssh"
	serv.Output = banner
	serv.OutputLen = len(banner)
	portrel := &oamgen.PortRelation{Name: "tcp_port_" + strconv.Itoa(port), PortNumber: port, Protocol: "TCP"}

	svc, err := support.CreateServiceAsset(e.Session, entity, portrel, serv, nil, sp.source)
	if err != nil || svc == nil {
		return nil, outcomeStoreFailed
	}

	var stored int
	for _, key := range keys {
		if support.StoreFingerprint(e, svc, sp.source, fingerprint.SSHHostKey, key) {
			stored++
		}
	}

	o := outcomeRecorded
	if stored == 0 {
		o = outcomeStoreFailed
	}

	return &support.Finding{From: entity, FromName: entity.Asset.Key(), To: svc, ToName: "Service: " + serv.ID,
		Rel: portrel}, o
}
