// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ntlm_probes reads the names a server gives for itself when a
// client starts an NTLM login: the DNS name of its host, its domain and its
// forest. In active mode, and only when options.exposure_checks is on, it
// starts a login with no name and no password on the RDP, SMB, MS-SQL,
// SMTP, IMAP and POP3 services it finds, and on web services that offer NTLM, reads
// the CHALLENGE the server answers with, and cancels the login. The names
// are stored as FQDNs the Service names (hostname, domain). A target
// may log the attempt as a failed login.
package ntlm_probes

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/open-asset-model/platform"
)

type ntlmProbing struct {
	name   string
	log    *slog.Logger
	source *et.Source
}

// NewNTLMProbing returns the plugin that reads the names in NTLM
// challenges.
func NewNTLMProbing() et.Plugin {
	return &ntlmProbing{
		name:   "NTLM-Probes",
		source: &et.Source{Name: "NTLM-Probes", Confidence: 90},
	}
}

func (np *ntlmProbing) Name() string {
	return np.name
}

func (np *ntlmProbing) Start(r et.Registry) error {
	np.log = r.Log().WithGroup("plugin").With("name", np.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       np,
		Name:         np.name + "-Handler",
		Position:     47,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.Service,
		Probes:       true,
		Callback:     np.check,
	}); err != nil {
		return err
	}

	np.log.Info("Plugin started")
	return nil
}

func (np *ntlmProbing) Stop() {
	np.log.Info("Plugin stopped")
}

// protocolOf is the exchange that asks serv for a CHALLENGE, or "" when it
// offers no NTLM login this plugin can start.
func protocolOf(serv *platform.Service) string {
	switch serv.Type {
	case "rdp", "smb", "mssql", "smtp", "imap", "pop3":
		return serv.Type
	case "web-service":
		if authScheme(serv.Attributes) != "" {
			return "http"
		}
	}
	return ""
}

func (np *ntlmProbing) check(e *et.Event) error {
	serv, ok := e.Entity.Asset.(*platform.Service)
	if !ok {
		return errors.New("failed to extract the Service asset")
	}
	cfg := e.Session.Config()
	if !cfg.Active || !cfg.ExposureChecks() {
		return nil
	}
	proto := protocolOf(serv)
	if proto == "" {
		return nil
	}

	since, err := support.TTLStartTime(cfg, string(oam.Service), string(oam.FQDN), np.name)
	if err != nil || since.IsZero() {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, np.source, since) {
		return nil
	}

	host, port, withTLS := np.target(e, since)
	if host == "" || !support.SendablePort(cfg, port) {
		return nil
	}
	if err := support.PaceProbe(e, host); err != nil {
		return nil
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	raw, err := np.ask(e, proto, serv, addr, withTLS)
	support.RecordProbe(e, addr, err, time.Since(start))
	support.MarkAssetMonitored(e.Session, e.Entity, np.source)
	if err != nil {
		return nil
	}

	info, err := parseChallenge(findChallenge(raw))
	if err != nil || info.empty() {
		return nil
	}
	np.store(e, addr, info)
	return nil
}

// target is the address the service is reached at, its port, and whether
// it speaks TLS from the start (it presented a certificate).
func (np *ntlmProbing) target(e *et.Event, since time.Time) (string, int, bool) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	var host string
	var port int
	if edges, err := e.Session.DB().IncomingEdges(ctx, e.Entity, since); err == nil && len(edges) > 0 {
		ends := amassdb.EdgeEnds(ctx, e.Session.DB(), edges, true)
		for _, edge := range edges {
			portrel, ok := edge.Relation.(*general.PortRelation)
			a, found := ends[edge.FromEntity.ID]
			if !ok || !found || !strings.EqualFold(portrel.Protocol, "tcp") {
				continue
			}
			// an address is preferred: the exchange needs no name
			if ip, isIP := a.Asset.(*network.IPAddress); isIP {
				host, port = ip.Address.String(), portrel.PortNumber
				break
			}
			if fqdn, isName := a.Asset.(*oamdns.FQDN); isName && host == "" {
				host, port = fqdn.Name, portrel.PortNumber
			}
		}
	}

	withTLS := false
	if edges, err := e.Session.DB().OutgoingEdges(ctx, e.Entity, since, "certificate"); err == nil {
		withTLS = len(edges) > 0
	}
	return host, port, withTLS
}

// ask runs the exchange proto over the session's active route.
func (np *ntlmProbing) ask(e *et.Event, proto string, serv *platform.Service, addr string,
	withTLS bool) ([]byte, error) {
	base := e.Session.Config().ProbeTimeout()
	limit := amassnet.ActiveTimeout(e.Session.Ctx(), 20*time.Second)
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), limit)
	defer cancel()

	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	if proto == "http" {
		scheme := "http://"
		if withTLS {
			scheme = "https://"
		}
		return httpChallenge(ctx, noRedirects(e.Session.Clients().Probe), scheme+addr+"/", authScheme(serv.Attributes))
	}

	dctx, dcancel := context.WithTimeout(ctx, amassnet.ActiveTimeout(ctx, base))
	conn, err := amassnet.NewActiveDialContext(base)(dctx, "tcp", addr)
	dcancel()
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	// the exchange's time starts here: the dial may have waited its turn
	_ = conn.SetDeadline(time.Now().Add(limit))
	ctx, cancel = context.WithTimeout(e.Session.Ctx(), limit)
	defer cancel()

	// a mail service on its implicit TLS port speaks TLS from the start
	if withTLS && proto != "rdp" && proto != "smb" && proto != "mssql" {
		tc, err := startTLS(ctx, conn)
		if err != nil {
			return nil, err
		}
		conn = tc
	}

	switch proto {
	case "smtp":
		return smtpChallenge(ctx, conn, withTLS)
	case "imap":
		return imapChallenge(ctx, conn, withTLS)
	case "pop3":
		return pop3Challenge(ctx, conn, withTLS)
	case "rdp":
		return rdpChallenge(ctx, conn)
	case "smb":
		return smbChallenge(conn)
	case "mssql":
		return mssqlChallenge(ctx, conn)
	}
	return nil, errNoNTLM
}

// noRedirects is client without following redirects: the challenge is in
// the answer to the request itself.
func noRedirects(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// dnsName matches a DNS name of two labels or more.
var dnsName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// selfNames are the DNS names a challenge gives, by the label the Service
// names each with: its host's name (hostname), and its domain and forest
// (domain). A NetBIOS name, with no dot, is not a DNS name.
func selfNames(info serverInfo) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	add := func(label, name string) {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if !dnsName.MatchString(name) || net.ParseIP(name) != nil || seen[name] {
			return
		}
		seen[name] = true
		out[label] = append(out[label], name)
	}
	add("hostname", info.DNSComputer)
	add("domain", info.DNSDomain)
	add("domain", info.DNSTree)
	return out
}

// store records the names the challenge gave as FQDNs the Service names,
// and dispatches those in scope.
func (np *ntlmProbing) store(e *et.Event, addr string, info serverInfo) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 20*time.Second)
	defer cancel()

	for label, names := range selfNames(info) {
		for _, name := range names {
			fqdn := &oamdns.FQDN{Name: name}
			ent, err := support.CreateAsset(ctx, e.Session, fqdn, np.source)
			if err != nil || ent == nil {
				continue
			}
			_, _ = support.Relate(ctx, e.Session, e.Entity, &general.SimpleRelation{Name: label}, ent, np.source)
			if _, conf := e.Session.Scope().IsAssetInScope(fqdn, 0); conf > 0 {
				np.dispatch(e, ent, name)
			}
		}
	}
	np.log.Info("names found in an NTLM challenge", "address", addr, "netbios_computer", info.NetBIOSComputer,
		"netbios_domain", info.NetBIOSDomain, "dns_computer", info.DNSComputer, "dns_domain", info.DNSDomain,
		"dns_tree", info.DNSTree, "os_version", info.OSVersion)
}

func (np *ntlmProbing) dispatch(e *et.Event, ent *dbt.Entity, name string) {
	_ = e.Dispatcher.DispatchEvent(&et.Event{Name: name, Entity: ent, Session: e.Session})
}
