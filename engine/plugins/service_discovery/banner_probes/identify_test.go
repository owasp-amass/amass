// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A protocol may list no ports only when it is recognized on any port.
func TestCatalogAnyPortProtocols(t *testing.T) {
	ok := catalog{Protocols: []protocol{{ServiceType: "a", AnyPort: true, Greeting: "^A", Source: "https://a"}}}
	if err := ok.validate(); err != nil {
		t.Errorf("an any-port protocol without ports was refused: %v", err)
	}
	bad := catalog{Protocols: []protocol{{ServiceType: "a", Greeting: "^A", Source: "https://a"}}}
	if err := bad.validate(); err == nil {
		t.Error("a protocol with no ports and not any_port was accepted")
	}
}

// What a port says first is recognized whatever the port when the greeting
// is distinctive, by its listed port otherwise, and a TLS service whose
// greeting is not recognized is still a TLS service.
func TestRecognize(t *testing.T) {
	c, err := loadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	mysql := append([]byte{0x4a, 0x00, 0x00, 0x00, 0x0a}, []byte("8.0.36\x00\x08\x00\x00\x00")...)
	for _, tc := range []struct {
		name string
		port int
		h    heard
		want string
	}{
		{"ssh on another port", 2222, heard{data: []byte("SSH-2.0-OpenSSH_9.6\r\n")}, "ssh"},
		{"mysql handshake", 13306, heard{data: mysql}, "mysql"},
		{"vnc", 5901, heard{data: []byte("RFB 003.008\n")}, "vnc"},
		{"telnet negotiation", 2323, heard{data: []byte{0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20}}, "telnet"},
		{"smtp on its own port", 25, heard{data: []byte("220 mx.example.com ESMTP\r\n")}, "smtp"},
		{"smtp elsewhere is not distinctive", 2525, heard{data: []byte("220 mx.example.com ESMTP\r\n")}, ""},
		{"silent tls", 8883, heard{tls: true}, "tls"},
		{"tls with an unknown greeting", 9993, heard{tls: true, data: []byte("* OK ready\r\n")}, "tls"},
		{"tls with a known greeting", 465, heard{tls: true, data: []byte("220 mx.example.com ESMTP\r\n")}, "smtp"},
		{"silence", 8000, heard{}, ""},
	} {
		got, _, ok := c.recognize(tc.port, tc.h)
		if ok != (tc.want != "") || got != tc.want {
			t.Errorf("%s: recognize = %q (%v), want %q", tc.name, got, ok, tc.want)
		}
	}
}

func TestPrintable(t *testing.T) {
	if got := printable([]byte("220 ready\r\n")); got != "220 ready" {
		t.Errorf("printable = %q", got)
	}
	if got := printable([]byte{0xff, 0xfd, 'a', 0x00}); got != `\xff\xfda\x00` {
		t.Errorf("printable = %q", got)
	}
}

// shortWait makes the identification listen briefly in a test.
func shortWait(t *testing.T) {
	t.Helper()
	old := greetingWait
	greetingWait = 300 * time.Millisecond
	t.Cleanup(func() { greetingWait = old })
}

func noPace() error { return nil }

func anything(heard) bool { return true }

// A server that speaks first is heard on one connection, and nothing is
// written to it.
func TestIdentifyHearsAGreeting(t *testing.T) {
	shortWait(t)
	var d net.Dialer
	var conns atomic.Int32
	addr := listen(t, func(c net.Conn) {
		conns.Add(1)
		_, _ = c.Write([]byte("RFB 003.008\n"))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if n, _ := c.Read(make([]byte, 1)); n > 0 {
			t.Error("the identification sent data to the server")
		}
	})

	h, err := identifyAt(context.Background(), d.DialContext, addr, true, 0, nil, anything, noPace)
	if err != nil || string(h.data) != "RFB 003.008\n" || h.tls {
		t.Fatalf("heard %q (tls %v), %v", h.data, h.tls, err)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A silent port that may be sent data is tried with a TLS handshake, and
// what it says inside is heard with the certificate it presented.
func TestIdentifyTriesTLSOnASilentPort(t *testing.T) {
	shortWait(t)
	cfg := testTLSConfig(t, "mail.example.com")
	var d net.Dialer
	addr := listen(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		_, _ = tc.Write([]byte("220 mail.example.com ESMTP\r\n"))
		time.Sleep(500 * time.Millisecond)
	})

	h, err := identifyAt(context.Background(), d.DialContext, addr, true, 0, nil, anything, noPace)
	if err != nil || !h.tls || string(h.data) != "220 mail.example.com ESMTP\r\n" {
		t.Fatalf("heard %q (tls %v), %v", h.data, h.tls, err)
	}
	if len(h.certs) != 1 || h.certs[0].Subject.CommonName != "mail.example.com" {
		t.Errorf("certificates = %v", h.certs)
	}
}

// A silent port that may not be sent data (a printer port) is only
// listened to: no handshake is tried and nothing is written.
func TestIdentifyOnlyListensWhereItMayNotSend(t *testing.T) {
	shortWait(t)
	var d net.Dialer
	var conns atomic.Int32
	addr := listen(t, func(c net.Conn) {
		conns.Add(1)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if n, _ := c.Read(make([]byte, 1)); n > 0 {
			t.Error("the identification sent data to a port it may not send to")
		}
	})

	h, err := identifyAt(context.Background(), d.DialContext, addr, false, 0, nil, anything, noPace)
	if err != nil || len(h.data) != 0 || h.tls {
		t.Fatalf("heard %q (tls %v), %v", h.data, h.tls, err)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A pace that refuses stops the identification before it connects.
func TestIdentifyStopsWhenPacingStops(t *testing.T) {
	stopped := errors.New("session stopped")
	var d net.Dialer
	if _, err := identifyAt(context.Background(), d.DialContext, "127.0.0.1:1", true, 0, nil, anything,
		func() error { return stopped }); !errors.Is(err, stopped) {
		t.Errorf("err = %v, want the pace's error", err)
	}
}

// testTLSConfig is a server configuration with a self-signed certificate
// for name.
func testTLSConfig(t *testing.T, name string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(465), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}
