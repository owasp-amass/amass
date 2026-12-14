// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

type httpProbing struct {
	name    string
	log     *slog.Logger
	fqdnend *fqdnEndpoint
	ipaddr  *ipaddrEndpoint
	source  *et.Source
	summary *support.Tallies
}

func NewHTTPProbing() et.Plugin {
	hp := &httpProbing{
		name: "HTTP-Probes",
		source: &et.Source{
			Name:       "HTTP-Probes",
			Confidence: 100,
		},
	}
	hp.summary = support.NewTallies(probeOutcomes, func() *slog.Logger { return hp.log }, probeSummary)
	return hp
}

func (hp *httpProbing) Name() string {
	return hp.name
}

func (hp *httpProbing) Start(r et.Registry) error {
	hp.log = r.Log().WithGroup("plugin").With("name", hp.name)

	hp.fqdnend = &fqdnEndpoint{
		name:   hp.name + "-FQDN-Interrogation",
		plugin: hp,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       hp,
		Name:         hp.fqdnend.name,
		Position:     41,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms: []string{
			string(oam.Service),
			string(oam.TLSCertificate),
		},
		EventType: oam.FQDN,
		Probes:    true,
		Callback:  hp.fqdnend.check,
	}); err != nil {
		return err
	}

	hp.ipaddr = &ipaddrEndpoint{
		name:   hp.name + "-IPAddress-Interrogation",
		plugin: hp,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       hp,
		Name:         hp.ipaddr.name,
		Position:     42,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms: []string{
			string(oam.Service),
			string(oam.TLSCertificate),
		},
		EventType: oam.IPAddress,
		Probes:    true,
		Callback:  hp.ipaddr.check,
	}); err != nil {
		return err
	}

	hp.log.Info("Plugin started")
	return nil
}

func (hp *httpProbing) Stop() {
	hp.summary.FlushAll()
	hp.log.Info("Plugin stopped")
}

func (hp *httpProbing) query(e *et.Event, entity *dbt.Entity, target string, port int) []*support.Finding {
	findings, _ := hp.queryPort(e, entity, target, port)
	return findings
}

// queryPort is query, also returning the request's error, so a caller can
// tell a port nothing listens on from one that answered as something other
// than a web server (reachedNonWeb).
func (hp *httpProbing) queryPort(e *et.Event, entity *dbt.Entity, target string, port int) ([]*support.Finding, error) {
	var findings []*support.Finding
	e.Session.NetSem().Acquire()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), amassnet.ActiveTimeout(e.Session.Ctx(), 15*time.Second))
	defer cancel()

	start := time.Now()
	client, last := sameOriginClient(e.Session.Clients().Probe, target)
	resp, err := amasshttp.RequestWebPage(ctx, client,
		&amasshttp.Request{URL: target, MaxBytes: pageMaxBytes, Truncate: true})
	e.Session.NetSem().Release()
	support.RecordProbe(e, target, err, time.Since(start))

	outcome := probeNoAnswer
	if errors.Is(err, amassnet.ErrInternalAddress) {
		outcome = probeInternal
	}
	if err == nil && resp != nil {
		// a redirect answer describes no page, so it has no favicon or
		// fingerprints of its own
		var favicon string
		loc := support.RedirectLocation(last(), resp)
		if loc == "" {
			favicon = hp.faviconHash(e, target)
		}
		findings = append(findings, hp.store(e, resp, entity, port, favicon, loc)...)

		switch {
		case len(findings) == 0:
			outcome = probeNotStored
		case loc != "":
			outcome = probeRedirect
		default:
			outcome = probePage
		}
	}
	hp.summary.Record(e.Session, outcome)
	return findings, err
}

// reachedNonWeb reports whether a failed request reached something that
// listens but did not answer as a web server: the connection was made, and
// what came back (or the silence) was not HTTP. A connection that was
// refused or never made, an internal address, a stopped session and a web
// server that answered plain HTTP to an HTTPS request are not.
func reachedNonWeb(err error) bool {
	if err == nil || errors.Is(err, amassnet.ErrInternalAddress) || errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return false
	}
	return !strings.Contains(err.Error(), "HTTP response to HTTPS client")
}

// pageMaxBytes bounds how much of a probed page is read and stored; the
// start of a longer page still gives its headers, title and fingerprints.
const pageMaxBytes = 4 << 20

// faviconMaxBytes bounds the favicon body that is hashed; real icons are small,
// and a larger body is an error or default page rather than an icon.
const faviconMaxBytes = 1 << 20

// faviconHash fetches the service's /favicon.ico and returns its hash in the
// convention Shodan and most recon tools use, or "" when there is no usable
// icon. It is stored like the other fingerprints so that services sharing a
// favicon can be found by value — the signal used to locate an origin server
// behind a CDN by its favicon hash.
func (hp *httpProbing) faviconHash(e *et.Event, target string) string {
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), amassnet.ActiveTimeout(e.Session.Ctx(), 10*time.Second))
	defer cancel()

	// an icon another site serves is not fetched: the request stays in scope
	client := support.ScopedRedirects(e.Session.Clients().Probe,
		func(host string) bool { return support.HostInScope(e, host) },
		func(host string) error { return support.PaceProbe(e, host) })
	resp, err := amasshttp.RequestWebPage(ctx, client,
		&amasshttp.Request{URL: target + "/favicon.ico", MaxBytes: faviconMaxBytes})
	if err != nil || resp == nil || resp.StatusCode != 200 || len(resp.Body) == 0 {
		return ""
	}

	return fingerprint.FaviconHash([]byte(resp.Body))
}

func (hp *httpProbing) store(e *et.Event, resp *amasshttp.Response, entity *dbt.Entity, port int, favicon,
	redirect string) []*support.Finding {
	addr := entity.Asset.Key()
	serv := support.ServiceWithIdentifier(addr, "tcp", port)

	serv.Type = "web-service"
	serv.Output = resp.Body
	serv.OutputLen = int(resp.Length)
	// the headers as the crawler keeps a page's: a cookie as its name and
	// attributes without its value, within the same limits; every header
	// name is kept, since products are told by them
	serv.Attributes = support.KeptHeaders(resp.Header, nil, semantics.Crawler())

	var c *oamcert.TLSCertificate
	firstAsset, firstCert, findings := hp.createCertificates(e.Session, resp)
	if firstAsset != nil {
		var valid bool
		c, valid = firstAsset.Asset.(*oamcert.TLSCertificate)
		if !valid {
			return findings
		}
	}

	portrel := &oamgen.PortRelation{
		Name:       fmt.Sprintf("tcp_port_%d", port),
		PortNumber: port,
		Protocol:   "TCP",
	}

	s, err := support.CreateServiceAsset(e.Session, entity, portrel, serv, c, hp.source)
	if err != nil {
		return findings
	}

	serv, valid := s.Asset.(*oamplat.Service)
	if !valid {
		return findings
	}

	if redirect != "" {
		hp.storeRedirect(e, s, redirect)
	} else {
		hp.storeFingerprints(e, s, resp, favicon)
	}

	// for adding the source information
	findings = append(findings, &support.Finding{
		From:     entity,
		FromName: addr,
		To:       s,
		ToName:   "Service: " + serv.ID,
		Rel:      portrel,
	})

	if firstAsset != nil && firstCert != nil {
		findings = append(findings, &support.Finding{
			From:     s,
			FromName: "Service: " + serv.ID,
			To:       firstAsset,
			ToName:   c.SerialNumber,
			ToMeta:   firstCert,
			Rel:      &oamgen.SimpleRelation{Name: "certificate"},
		})
	}
	return findings
}

// storeFingerprints records the page's web fingerprints (title, analytics
// identifiers, content hash, favicon hash) as shared Identifiers linked from the
// service by a "fingerprint" edge, under the id_types of the fingerprint package
// that every collector shares, so services and hosts sharing a value can be
// found by it.
func (hp *httpProbing) storeFingerprints(e *et.Event, svc *dbt.Entity, resp *amasshttp.Response, favicon string) {
	fps := fingerprint.FromHTTP(resp.Header, resp.Body)
	if favicon != "" {
		fps = append(fps, fingerprint.Fingerprint{Name: fingerprint.FaviconMMH3, Value: favicon})
	}

	for _, fp := range fps {
		support.StoreFingerprint(e, svc, hp.source, fp.Name, fp.Value)
	}
}

func (hp *httpProbing) createCertificates(sess et.Session, resp *amasshttp.Response) (*dbt.Entity, *x509.Certificate, []*support.Finding) {
	if resp.TLS == nil || !resp.TLS.HandshakeComplete {
		return nil, nil, nil
	}

	return support.CreateCertificateChain(sess, resp.TLS.PeerCertificates, hp.source)
}
