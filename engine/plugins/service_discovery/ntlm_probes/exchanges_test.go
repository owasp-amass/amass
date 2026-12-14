// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// serve runs handle for each connection to a local listener.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(25), Subject: pkix.Name{CommonName: "mail.acme.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// transcript records the lines a fake server is sent.
type transcript struct {
	mu    sync.Mutex
	lines []string
}

func (tr *transcript) add(l string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.lines = append(tr.lines, l)
}

func (tr *transcript) has(prefix string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, l := range tr.lines {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

var challengeB64 = base64.StdEncoding.EncodeToString(testChallenge(acmeNames))

func checkInfo(t *testing.T, raw []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	info, err := parseChallenge(findChallenge(raw))
	if err != nil || info.DNSComputer != "web01.corp.acme.example" {
		t.Errorf("info = %+v, %v", info, err)
	}
}

// An SMTP server that offers NTLM only after STARTTLS is asked behind it,
// and the login is cancelled.
func TestSMTPChallenge(t *testing.T) {
	cfg := serverTLS(t)
	var tr transcript
	addr := serve(t, func(c net.Conn) {
		rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
		say := func(s string) { _, _ = rw.WriteString(s + "\r\n"); _ = rw.Flush() }
		say("220 mail.acme.example ESMTP")
		tlsOn := false
		for {
			l, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			tr.add(l)
			switch {
			case strings.HasPrefix(l, "EHLO") && !tlsOn:
				say("250-mail.acme.example")
				say("250 STARTTLS")
			case strings.HasPrefix(l, "EHLO"):
				say("250-mail.acme.example")
				say("250 AUTH LOGIN NTLM")
			case l == "STARTTLS":
				say("220 go ahead")
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				tlsOn = true
				rw = bufio.NewReadWriter(bufio.NewReader(tc), bufio.NewWriter(tc))
			case strings.HasPrefix(l, "AUTH NTLM "):
				say("334 " + challengeB64)
			case l == "*":
				say("501 cancelled")
			case l == "QUIT":
				say("221 bye")
				return
			}
		}
	})

	raw, err := smtpChallenge(context.Background(), dial(t, addr), false)
	checkInfo(t, raw, err)
	time.Sleep(100 * time.Millisecond)
	if !tr.has("STARTTLS") || !tr.has("*") {
		t.Errorf("transcript = %v", tr.lines)
	}
}

// A server that does not offer NTLM is not sent a login.
func TestSMTPWithoutNTLM(t *testing.T) {
	var tr transcript
	addr := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 mail.acme.example ESMTP\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			tr.add(strings.TrimSpace(l))
			_, _ = io.WriteString(c, "250-mail.acme.example\r\n250 AUTH PLAIN\r\n")
		}
	})
	if _, err := smtpChallenge(context.Background(), dial(t, addr), false); err != errNoNTLM {
		t.Errorf("err = %v, want errNoNTLM", err)
	}
	if tr.has("AUTH") {
		t.Errorf("a login was started: %v", tr.lines)
	}
}

func TestIMAPChallenge(t *testing.T) {
	var tr transcript
	addr := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "* OK IMAP4rev1 ready\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			tr.add(l)
			f := strings.Fields(l)
			switch {
			case len(f) == 2 && f[1] == "CAPABILITY":
				_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1 AUTH=NTLM\r\n"+f[0]+" OK done\r\n")
			case len(f) == 3 && f[1] == "AUTHENTICATE":
				_, _ = io.WriteString(c, "+ \r\n")
			case l == "*":
				_, _ = io.WriteString(c, "a2 BAD cancelled\r\n")
			case strings.HasPrefix(l, "TlRMTVNTUA"):
				_, _ = io.WriteString(c, "+ "+challengeB64+"\r\n")
			}
		}
	})
	raw, err := imapChallenge(context.Background(), dial(t, addr), false)
	checkInfo(t, raw, err)
}

func TestPOP3Challenge(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "+OK POP3 ready\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch l = strings.TrimRight(l, "\r\n"); {
			case l == "CAPA":
				_, _ = io.WriteString(c, "+OK\r\nUSER\r\nSASL NTLM PLAIN\r\n.\r\n")
			case l == "AUTH NTLM":
				_, _ = io.WriteString(c, "+ \r\n")
			case strings.HasPrefix(l, "TlRMTVNTUA"):
				_, _ = io.WriteString(c, "+ "+challengeB64+"\r\n")
			case l == "*":
				_, _ = io.WriteString(c, "-ERR cancelled\r\n")
			}
		}
	})
	raw, err := pop3Challenge(context.Background(), dial(t, addr), false)
	checkInfo(t, raw, err)
}

// A web server answers the NTLM authorization with its challenge.
func TestHTTPChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "NTLM TlRMTVNTUA") {
			w.Header().Set("WWW-Authenticate", "NTLM "+challengeB64)
		} else {
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	if got := authScheme(map[string][]string{"Www-Authenticate": {"Negotiate", "NTLM"}}); got != "NTLM" {
		t.Errorf("scheme = %q", got)
	}
	if got := authScheme(map[string][]string{"WWW-Authenticate": {"Basic realm=x", ""}}); got != "" {
		t.Errorf("scheme = %q for Basic", got)
	}
	raw, err := httpChallenge(context.Background(), srv.Client(), srv.URL+"/", "NTLM")
	checkInfo(t, raw, err)
}

// An SMB server is negotiated with, then sent a session setup whose answer
// carries the challenge.
func TestSMBChallenge(t *testing.T) {
	var got [][]byte
	var mu sync.Mutex
	addr := serve(t, func(c net.Conn) {
		for i := 0; i < 2; i++ {
			msg, err := readSMB(c)
			if err != nil {
				return
			}
			mu.Lock()
			got = append(got, msg)
			mu.Unlock()
			reply := smb2Header(binary.LittleEndian.Uint16(msg[12:14]), uint64(i))
			if i == 1 {
				binary.LittleEndian.PutUint32(reply[8:], 0xc0000016)
				reply = append(reply, spnegoInit(testChallenge(acmeNames))...)
			} else {
				reply = append(reply, make([]byte, 65)...)
			}
			_, _ = c.Write(smbFrame(reply))
		}
	})
	raw, err := smbChallenge(dial(t, addr))
	checkInfo(t, raw, err)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || binary.LittleEndian.Uint16(got[0][12:14]) != 0 || binary.LittleEndian.Uint16(got[1][12:14]) != 1 ||
		!bytes.Contains(got[1], negotiateMessage()) {
		t.Errorf("the server was not sent a negotiate then a session setup carrying NTLM")
	}
}

// An RDP server that selects network level authentication is asked inside
// TLS; one that selects plain TLS is not.
func TestRDPChallenge(t *testing.T) {
	cfg := serverTLS(t)
	rdpServer := func(selected byte) string {
		return serve(t, func(c net.Conn) {
			req := make([]byte, 19)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			_, _ = c.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
				0x02, 0x00, 0x08, 0x00, selected, 0x00, 0x00, 0x00})
			tc := tls.Server(c, cfg)
			if tc.Handshake() != nil {
				return
			}
			buf := make([]byte, 512)
			if n, _ := tc.Read(buf); n == 0 || !bytes.Contains(buf[:n], negotiateMessage()) {
				return
			}
			_, _ = tc.Write(tsRequest(testChallenge(acmeNames)))
		})
	}

	raw, err := rdpChallenge(context.Background(), dial(t, rdpServer(rdpProtocolHybrid)))
	checkInfo(t, raw, err)
	if _, err := rdpChallenge(context.Background(), dial(t, rdpServer(rdpProtocolSSL))); err != errNoNTLM {
		t.Errorf("plain TLS RDP: err = %v, want errNoNTLM", err)
	}
}
