// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

// The hellos load, each is well formed for its protocol, and no hello
// lists a port the greetings catalog probes.
func TestHellosCatalog(t *testing.T) {
	hs, err := loadHellos()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := loadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range hs.ports() {
		if slices.Contains(cat.probedPorts(), p) {
			t.Errorf("port %d is listed by a hello and by protocols.json", p)
		}
	}

	byName := map[string][]byte{}
	for _, h := range hs.Hellos {
		byName[h.Name] = h.payload
	}
	// the length each protocol's own header gives is the payload's
	if p := byName["rdp-connection-request"]; len(p) < 4 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		t.Errorf("the RDP request's TPKT length is wrong: % x", p)
	}
	if p := byName["smb2-negotiate"]; len(p) < 8 || int(binary.BigEndian.Uint32(p[0:4])) != len(p)-4 ||
		!bytes.Equal(p[4:8], []byte("\xfeSMB")) {
		t.Errorf("the SMB2 negotiate's session length is wrong: % x", p)
	}
	if p := byName["mssql-prelogin"]; len(p) < 4 || p[0] != 0x12 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		t.Errorf("the MS-SQL prelogin's length is wrong: % x", p)
	}
	if p := byName["ldap-root-entry"]; len(p) < 2 || p[0] != 0x30 || int(p[1]) != len(p)-2 {
		t.Errorf("the LDAP search's length is wrong: % x", p)
	}

	bad := helloCatalog{Hellos: []hello{{Name: "x", Rarity: 3, Payload: "zz", Source: "https://a"}}}
	if err := bad.validate(); err == nil {
		t.Error("a payload that is not hexadecimal was accepted")
	}
	bad = helloCatalog{Hellos: []hello{{Name: "x", Rarity: 0, Payload: "00", Source: "https://a"}}}
	if err := bad.validate(); err == nil {
		t.Error("rarity 0 was accepted")
	}
	bad = helloCatalog{Hellos: []hello{{Name: "x", Rarity: 1, Payload: "00", ServiceType: "x", Source: "https://a"}}}
	if err := bad.validate(); err == nil {
		t.Error("a service type without a response was accepted")
	}
}

// A port is sent the hellos it is known for first, then those the
// intensity allows; intensity 0 sends none.
func TestHellosForAPort(t *testing.T) {
	hs, err := loadHellos()
	if err != nil {
		t.Fatal(err)
	}
	names := func(list []hello) []string {
		var out []string
		for _, h := range list {
			out = append(out, h.Name)
		}
		return out
	}

	if got := hs.forPort(3389, 0); len(got) != 0 {
		t.Errorf("intensity 0 sends %v", names(got))
	}
	if got := names(hs.forPort(3389, 2)); !slices.Equal(got, []string{"rdp-connection-request", "blank-lines"}) {
		t.Errorf("port 3389 at intensity 2 = %v", got)
	}
	if got := names(hs.forPort(8000, 2)); !slices.Equal(got, []string{"blank-lines"}) {
		t.Errorf("port 8000 at intensity 2 = %v", got)
	}
	if got := names(hs.forPort(8000, 9)); len(got) != len(hs.Hellos) || got[0] != "blank-lines" {
		t.Errorf("port 8000 at intensity 9 = %v", got)
	}
}

// Each hello's response pattern recognizes what its server answers.
func TestHelloResponses(t *testing.T) {
	hs, err := loadHellos()
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string][]byte{
		"rdp-connection-request": {0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00},
		"smb2-negotiate": append([]byte{0x00, 0x00, 0x00, 0x80}, []byte("\xfeSMB@\x00\x00\x00")...),
		"mssql-prelogin": {0x04, 0x01, 0x00, 0x25, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x06},
		"ldap-root-entry": {0x30, 0x84, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01, 0x01, 0x64, 0x84, 0x00, 0x00,
			0x00, 0xf7},
	}
	for _, h := range hs.Hellos {
		if h.re == nil {
			continue
		}
		answer, ok := answers[h.Name]
		if !ok {
			t.Errorf("no answer to test %s against", h.Name)
			continue
		}
		if !h.re.MatchString(latin1(answer)) {
			t.Errorf("%s does not recognize % x", h.Name, answer)
		}
		if h.re.MatchString(latin1([]byte("HTTP/1.1 400 Bad Request\r\n"))) {
			t.Errorf("%s recognizes an HTTP answer", h.Name)
		}
	}
}

// A port that says nothing, even to a TLS handshake, is sent its hellos on
// new connections until one is answered as its protocol.
func TestIdentifySendsHellosToASilentPort(t *testing.T) {
	shortWait(t)
	hs, err := loadHellos()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := loadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var rdp []byte
	for _, h := range hs.Hellos {
		if h.Name == "rdp-connection-request" {
			rdp = h.payload
		}
	}

	var d net.Dialer
	addr := listen(t, func(c net.Conn) {
		// silent until the client speaks; answers only the RDP request
		buf := make([]byte, len(rdp))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil || !bytes.Equal(buf, rdp) {
			return
		}
		_, _ = c.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00})
	})

	h, err := identifyAt(context.Background(), d.DialContext, addr, true, 0, hs.forPort(3389, 2),
		func(h heard) bool { return cat.knows(3389, h) }, noPace)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, ok := cat.recognize(3389, h); !ok || got != "rdp" {
		t.Errorf("recognized %q (%v) from % x", got, ok, h.data)
	}

	// a port that may not be sent data is never sent a hello
	h, err = identifyAt(context.Background(), d.DialContext, addr, false, 0, hs.forPort(3389, 2),
		func(h heard) bool { return cat.knows(3389, h) }, noPace)
	if err != nil || h.hello != nil || len(h.data) != 0 {
		t.Errorf("a port that may not be sent data heard %q (hello %v), %v", h.data, h.hello, err)
	}
}
