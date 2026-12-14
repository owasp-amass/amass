// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
)

// greetingWait is how long the identification listens for a server that
// speaks first.
var greetingWait = 3 * time.Second

const (
	// moreWait is how long it waits for the rest of a greeting once its
	// first bytes arrive, for a server that sends it in pieces.
	moreWait = 200 * time.Millisecond
	// identifyName names the identification in the engine's records.
	identifyName = "Banner-Probes-Port-Identification"
	// tlsServiceType is the type of a TLS service whose greeting, if it
	// gave one, was not recognized.
	tlsServiceType = "tls"
)

// identifySource credits what the identification finds, as the banner
// probe's own findings are credited.
var identifySource = &et.Source{Name: "Banner-Probes", Confidence: 100}

// heard is what a server sent when a connection was made: its first bytes,
// and the certificates it presented when the connection was TLS.
type heard struct {
	data  []byte
	certs []*x509.Certificate
	tls   bool
}

// listenFor connects to addr and returns what the server sends first,
// within wait, writing nothing itself; with useTLS it completes a TLS
// handshake first and keeps the certificates presented, which are recorded
// and never trusted.
func listenFor(ctx context.Context, dial dialFunc, addr string, useTLS bool, dialTO, wait time.Duration) (heard, error) {
	if dialTO <= 0 {
		dialTO = defaultDialTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, dialTO)
	defer cancel()

	conn, err := dial(dctx, "tcp", addr)
	if err != nil {
		return heard{}, err
	}
	defer func() { _ = conn.Close() }()

	h := heard{tls: useTLS}
	if useTLS {
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		hctx, hcancel := context.WithTimeout(ctx, readTimeout)
		err := tc.HandshakeContext(hctx)
		hcancel()
		if err != nil {
			return heard{}, err
		}
		h.certs = tc.ConnectionState().PeerCertificates
		conn = tc
	}

	buf := make([]byte, maxGreeting)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	n, err := conn.Read(buf)
	for err == nil && n < len(buf) {
		_ = conn.SetReadDeadline(time.Now().Add(moreWait))
		var m int
		m, err = conn.Read(buf[n:])
		n += m
	}
	h.data = buf[:n]
	return h, nil
}

// identifyAt listens for what addr says first; when it says nothing and the
// port may be sent data (support.SendablePort), it tries a TLS handshake on
// a new connection and listens inside it. pace is called before each
// connection, and a pace that fails stops the identification.
func identifyAt(ctx context.Context, dial dialFunc, addr string, sendable bool, dialTO time.Duration,
	pace func() error) (heard, error) {
	if err := pace(); err != nil {
		return heard{}, err
	}
	h, err := listenFor(ctx, dial, addr, false, dialTO, greetingWait)
	if err != nil || len(h.data) > 0 || !sendable {
		return h, err
	}

	// a silent server may be waiting for a TLS handshake
	if err := pace(); err != nil {
		return h, nil
	}
	if t, err := listenFor(ctx, dial, addr, true, dialTO, greetingWait); err == nil {
		return t, nil
	}
	return h, nil
}

// IdentifyPort learns what listens on port of an in-scope address that
// accepted a connection but did not answer as a web server, as the HTTP
// probes find it. It listens for a greeting and, on a silent port that may
// be sent data, tries a TLS handshake and listens inside it. A greeting the
// catalog recognizes is stored as a Service of its type, and a TLS service
// whose greeting is not recognized as a Service of type tls with the
// certificate it presented. It sends no command and no credential.
func IdentifyPort(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int) {
	cat, err := loadCatalog()
	if err != nil {
		return
	}

	// the probe takes the session's active route, with longer waits through a proxy
	base := e.Session.Config().ProbeTimeout()
	to := amassnet.ActiveTimeout(e.Session.Ctx(), base)
	dial := amassnet.NewActiveDialContext(base)
	addr := net.JoinHostPort(ip.Address.String(), strconv.Itoa(port))
	gated := func(ctx context.Context, network, address string) (net.Conn, error) {
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		return dial(ctx, network, address)
	}

	start := time.Now()
	h, err := identifyAt(e.Session.Ctx(), gated, addr, support.SendablePort(e.Session.Config(), port), to,
		func() error { return support.PaceProbe(e, ip.Address.String()) })
	support.RecordProbe(e, addr, err, time.Since(start))
	if err != nil {
		return
	}

	serviceType, output, ok := cat.recognize(port, h)
	if !ok {
		return
	}
	if findings := storeService(e, entity, ip, port, serviceType, output, h.certs, identifySource); len(findings) > 0 {
		support.ProcessAssetsWithSource(e, findings, identifySource, identifySource.Name, identifyName)
	}
}

// recognize names the service heard on port: the catalog's protocol whose
// greeting the bytes match, or tls for a TLS service it does not recognize.
// output is the greeting, printable.
func (c catalog) recognize(port int, h heard) (serviceType, output string, ok bool) {
	output = printable(h.data)
	if p, found := c.classify(port, latin1(h.data)); found && len(h.data) > 0 {
		return p.ServiceType, output, true
	}
	if h.tls {
		return tlsServiceType, output, true
	}
	return "", "", false
}

// latin1 reads each byte as the character of the same number, so the
// catalog's patterns can name any byte (\xff is the byte 0xff).
func latin1(data []byte) string {
	r := make([]rune, len(data))
	for i, b := range data {
		r[i] = rune(b)
	}
	return string(r)
}

// printable is the greeting as text: printable characters as they are,
// every other byte as \xNN, without the line ending.
func printable(data []byte) string {
	var b strings.Builder
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, "\\x%02x", data[0])
		case unicode.IsPrint(r) || r == ' ':
			b.WriteRune(r)
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteRune(r)
		default:
			for _, c := range data[:size] {
				fmt.Fprintf(&b, "\\x%02x", c)
			}
		}
		data = data[size:]
	}
	return strings.TrimRight(b.String(), "\r\n\t ")
}

// storeService records the service heard on ip's port, with the
// certificate it presented, and returns the findings to process.
func storeService(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int, serviceType, output string,
	certs []*x509.Certificate, src *et.Source) []*support.Finding {
	serv := support.ServiceWithIdentifier(ip.Address.String(), "tcp", port)
	serv.Type = serviceType
	serv.Output = output
	serv.OutputLen = len(output)
	portrel := &oamgen.PortRelation{Name: "tcp_port_" + strconv.Itoa(port), PortNumber: port, Protocol: "TCP"}

	leaf, leafCert, findings := support.CreateCertificateChain(e.Session, certs, src)
	var cert *oamcert.TLSCertificate
	if leaf != nil {
		cert, _ = leaf.Asset.(*oamcert.TLSCertificate)
	}

	svc, err := support.CreateServiceAsset(e.Session, entity, portrel, serv, cert, src)
	if err != nil || svc == nil {
		return findings
	}

	findings = append(findings, &support.Finding{From: entity, FromName: entity.Asset.Key(), To: svc,
		ToName: "Service: " + serv.ID, Rel: portrel})
	if cert != nil {
		findings = append(findings, &support.Finding{From: svc, FromName: "Service: " + serv.ID, To: leaf,
			ToName: cert.SerialNumber, ToMeta: leafCert, Rel: &oamgen.SimpleRelation{Name: "certificate"}})
	}
	return findings
}
