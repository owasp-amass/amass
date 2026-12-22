// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/cookiejar"
	"time"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
)

// Clients bundles the clients + transports so you can close idle conns.
type Clients struct {
	General *http.Client
	Probe   *http.Client
	Crawl   *http.Client
	Bulk    *http.Client
	genTr   *http.Transport
	probTr  *http.Transport
	crwlTr  *http.Transport
	bulkTr  *http.Transport
}

// CloseIdleConnections is useful on session/engine shutdown.
// It does not kill in-flight requests, but it releases keep-alive sockets.
func (c *Clients) CloseIdleConnections() {
	if c.genTr != nil {
		c.genTr.CloseIdleConnections()
	}
	if c.probTr != nil {
		c.probTr.CloseIdleConnections()
	}
	if c.crwlTr != nil {
		c.crwlTr.CloseIdleConnections()
	}
	if c.bulkTr != nil {
		c.bulkTr.CloseIdleConnections()
	}
}

// bulkHeaderTimeout and bulkTimeout bound the Bulk client: a web archive's
// index for a whole domain often takes well over a minute to send its first
// byte, longer than the General client waits for a reply.
const (
	bulkHeaderTimeout = 3 * time.Minute
	bulkTimeout       = 4 * time.Minute
)

// generalTimeout and crawlTimeout are the time a General or Crawl request is
// given once it may go.
const (
	generalTimeout = time.Minute
	crawlTimeout   = 2 * time.Minute
)

// NewClients returns four tuned clients: API, Probe, Crawl and Bulk. They
// send from the local addresses whatever context a request carries; with the
// zero LocalAddrs, from the engine's (see amassnet.LocalAddrsFrom). The Probe
// client reaches the target's hosts, so it takes the active route, with its
// timeouts lengthened through a proxy; the zero Route sends it like the rest.
func NewClients(probeConnect time.Duration, local amassnet.LocalAddrs,
	active amassnet.Route) (*Clients, error) {
	genTr := newGeneralTransport(local)
	probTr := newProbeTransport(probeConnect, local, active)
	crwlTr := newCrawlTransport(local)
	bulkTr := newGeneralTransport(local)
	bulkTr.ResponseHeaderTimeout = bulkHeaderTimeout

	gjar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	cjar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	return &Clients{
		// data source queries are paced per host, adaptively; the probe
		// client is not (active probes have their own per-host pacer, and a
		// target's 503 is evidence, not a reason to slow down). The paced
		// clients have no Timeout: a request's time limit starts once its
		// wait for the source's turn is over (pacer.TransportWithin), so a
		// request is never left to give up while it waits.
		General: &http.Client{
			Transport: pacer.Default.TransportWithin(genTr, generalTimeout),
			Jar:       gjar,
		},
		// every HTTP probe passes the engine's probe gate, which gives each
		// request its time once it may go; a client Timeout would count the
		// wait for the gate
		Probe: &http.Client{
			Transport: amassnet.GateTransport(probTr, activeTimeout(active, 30*time.Second)),
		},
		// pages, not data sources: a page's 403 is not a denied key
		Crawl: &http.Client{
			Transport: pacer.Default.PageTransportWithin(crwlTr, crawlTimeout),
			Jar:       cjar,
		},
		// paced on the same per-host pacer as General
		Bulk: &http.Client{
			Transport: pacer.Default.TransportWithin(bulkTr, bulkTimeout),
		},
		genTr:  genTr,
		probTr: probTr,
		crwlTr: crwlTr,
		bulkTr: bulkTr,
	}, nil
}

// boundDial returns a dial function for the timeout that sends from the
// local addresses, whatever context it is given; with the zero LocalAddrs,
// the context decides. A session's clients fetch what collected data names,
// so the dial refuses internal addresses, except a proxy the environment
// names (amassnet.NewPublicProxyDialContext).
func boundDial(timeout time.Duration, local amassnet.LocalAddrs) amassnet.DialContext {
	dial := amassnet.NewPublicProxyDialContext(timeout)
	if local.IsZero() {
		return dial
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(amassnet.WithLocalAddrs(ctx, local), network, addr)
	}
}

func newGeneralTransport(local amassnet.LocalAddrs) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           boundDial(8*time.Second, local),
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		// prefer correct TLS verification for APIs
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DisableCompression: false, // allow gzip
	}
}

// activeTimeout lengthens d for the active route (see amassnet.ActiveTimeout).
func activeTimeout(active amassnet.Route, d time.Duration) time.Duration {
	return amassnet.ActiveTimeout(amassnet.WithActiveRoute(context.Background(), active), d)
}

// newProbeTransport returns the Probe client's transport, which connects
// within connect (the configuration's probe_timeout_ms, like the other
// probes), longer through a proxy route.
func newProbeTransport(connect time.Duration, local amassnet.LocalAddrs,
	active amassnet.Route) *http.Transport {
	if connect <= 0 {
		connect = 5 * time.Second
	}
	proxy, dial := http.ProxyFromEnvironment, boundDial(connect, local)
	if !active.IsZero() {
		// the active route replaces any proxy from the environment, and its
		// own proxy is reached from the session's addresses
		proxy = nil
		routed := active.PublicDialContext(connect)
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return routed(amassnet.WithLocalAddrs(ctx, local), network, addr)
		}
	}

	// A probe's connection is not kept for reuse: a sweep probes many
	// host:port pairs once each, and a transport that keeps connections
	// also keeps, for each pair that never gave one back, its record of the
	// request that waited for one, for as long as the session lasts.
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           dial,
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   activeTimeout(active, 6*time.Second),
		ExpectContinueTimeout: 0,
		ResponseHeaderTimeout: activeTimeout(active, 8*time.Second),
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DisableCompression:    true,
	}
}

func newCrawlTransport(local amassnet.LocalAddrs) *http.Transport {
	return &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DialContext:       boundDial(8*time.Second, local),
		ForceAttemptHTTP2: true,
		// crawling usually hits same hosts repeatedly; keep-alives pay off
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       120 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DisableCompression: false, // allow gzip to reduce bandwidth for HTML/JS/CSS
	}
}
