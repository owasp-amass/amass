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
// speaks first, or for the answer to a hello.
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
// the certificates it presented when the connection was TLS, and the hello
// it answered when one was sent.
type heard struct {
	data  []byte
	certs []*x509.Certificate
	tls   bool
	hello *hello
}

// exchange connects to addr, writes say when it is not empty, and returns
// what the server sends within wait; with useTLS it completes a TLS
// handshake first and keeps the certificates presented, which are recorded
// and never trusted. With nothing to say it writes nothing at all.
func exchange(ctx context.Context, dial dialFunc, addr string, useTLS bool, say []byte, dialTO,
	wait time.Duration) (heard, error) {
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
	if len(say) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(readTimeout))
		if _, err := conn.Write(say); err != nil {
			return heard{}, err
		}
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

// listenFor is exchange with nothing to say.
func listenFor(ctx context.Context, dial dialFunc, addr string, useTLS bool, dialTO, wait time.Duration) (heard, error) {
	return exchange(ctx, dial, addr, useTLS, nil, dialTO, wait)
}

// identifyAt listens for what addr says first. When it says nothing and the
// port may be sent data (support.SendablePort), it tries a TLS handshake on
// a new connection and listens inside it; when that says nothing either, it
// sends each hello in turn, each on a new connection and inside TLS when
// the handshake worked, until known recognizes an answer. pace is called
// before each connection, and a pace that fails stops the identification.
func identifyAt(ctx context.Context, dial dialFunc, addr string, sendable bool, dialTO time.Duration,
	hellos []hello, known func(heard) bool, pace func() error) (heard, error) {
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
		if len(t.data) > 0 {
			return t, nil
		}
		h = t
	}

	// a server that is still silent may be waiting for its client to speak
	for i := range hellos {
		if err := pace(); err != nil {
			break
		}
		r, err := exchange(ctx, dial, addr, h.tls, hellos[i].payload, dialTO, greetingWait)
		if err != nil || len(r.data) == 0 {
			continue
		}
		r.certs, r.hello = h.certs, &hellos[i]
		if known(r) {
			return r, nil
		}
	}
	return h, nil
}

// IdentifyPort learns what listens on port of an in-scope address that
// accepted a connection but did not answer as a web server, as the HTTP
// probes find it, and records it (identifyFindings).
func IdentifyPort(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int) {
	if findings := identifyFindings(e, entity, ip, port, identifySource); len(findings) > 0 {
		support.ProcessAssetsWithSource(e, findings, identifySource, identifySource.Name, identifyName)
	}
}

// identifyFindings listens for a greeting on ip's port and, on a silent
// port that may be sent data, tries a TLS handshake and then the hellos the
// configured intensity allows (options.probe_intensity). A greeting or an
// answer the catalogs recognize is stored as a Service of its type, and a
// TLS service that is not recognized as a Service of type tls with the
// certificate it presented. It sends no command and no credential.
func identifyFindings(e *et.Event, entity *dbt.Entity, ip *network.IPAddress, port int,
	src *et.Source) []*support.Finding {
	cat, err := loadCatalog()
	if err != nil {
		return nil
	}
	hs, err := loadHellos()
	if err != nil {
		return nil
	}

	// the probe takes the session's active route, with longer waits through a proxy
	cfg := e.Session.Config()
	base := cfg.ProbeTimeout()
	to := amassnet.ActiveTimeout(e.Session.Ctx(), base)
	dial := amassnet.NewActiveDialContext(base)
	addr := net.JoinHostPort(ip.Address.String(), strconv.Itoa(port))
	gated := func(ctx context.Context, network, address string) (net.Conn, error) {
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		return dial(ctx, network, address)
	}

	start := time.Now()
	h, err := identifyAt(e.Session.Ctx(), gated, addr, support.SendablePort(cfg, port), to,
		hs.forPort(port, cfg.ProbeIntensity()), func(h heard) bool { return cat.knows(port, h) },
		func() error { return support.PaceProbe(e, ip.Address.String()) })
	support.RecordProbe(e, addr, err, time.Since(start))
	if err != nil {
		return nil
	}

	serviceType, output, ok := cat.recognize(port, h)
	if !ok {
		return nil
	}
	return storeService(e, entity, ip, port, serviceType, output, h.certs, src)
}

// knows reports whether what was heard on port is recognized as more than
// a TLS service, so no further hello is needed.
func (c catalog) knows(port int, h heard) bool {
	serviceType, _, ok := c.recognize(port, h)
	return ok && serviceType != tlsServiceType
}

// recognize names the service heard on port: the service of the hello it
// answered when the answer is that hello's, else the catalog's protocol
// whose greeting the bytes match, else tls for a TLS service it does not
// recognize. output is what was heard, printable.
func (c catalog) recognize(port int, h heard) (serviceType, output string, ok bool) {
	output = printable(h.data)
	text := latin1(h.data)
	if len(h.data) > 0 && h.hello != nil && h.hello.re != nil && h.hello.re.MatchString(text) {
		return h.hello.ServiceType, output, true
	}
	if p, found := c.classify(port, text); found && len(h.data) > 0 {
		return p.ServiceType, output, true
	}
	if h.tls {
		return tlsServiceType, output, true
	}
	return "", "", false
}

// latin1 reads each byte as the character of the same number, so the
// catalogs' patterns can name any byte (\xff is the byte 0xff).
func latin1(data []byte) string {
	r := make([]rune, len(data))
	for i, b := range data {
		r[i] = rune(b)
	}
	return string(r)
}

// printable is what was heard as text: printable characters as they are,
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
