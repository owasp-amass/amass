// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// testChallenge is a CHALLENGE message whose target information gives the
// names, by AV pair identifier, and whose version is 10.0.20348.
func testChallenge(names map[uint16]string) []byte {
	var av []byte
	for _, id := range []uint16{avNbComputerName, avNbDomainName, avDNSComputerName, avDNSDomainName, avDNSTreeName} {
		v, ok := names[id]
		if !ok {
			continue
		}
		u := utf16.Encode([]rune(v))
		pair := make([]byte, 4+2*len(u))
		binary.LittleEndian.PutUint16(pair[0:], id)
		binary.LittleEndian.PutUint16(pair[2:], uint16(2*len(u)))
		for i, c := range u {
			binary.LittleEndian.PutUint16(pair[4+2*i:], c)
		}
		av = append(av, pair...)
	}
	av = append(av, 0, 0, 0, 0)

	msg := make([]byte, 56)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 2)
	binary.LittleEndian.PutUint32(msg[20:], 0x02000000|0x00800000|0x00000001)
	copy(msg[24:32], "chalnge!")
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(av)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(av)))
	binary.LittleEndian.PutUint32(msg[44:], 56)
	copy(msg[48:], []byte{10, 0, 0x7c, 0x4f, 0, 0, 0, 15})
	return append(msg, av...)
}

var acmeNames = map[uint16]string{
	avNbComputerName:  "WEB01",
	avNbDomainName:    "ACME",
	avDNSComputerName: "web01.corp.acme.example",
	avDNSDomainName:   "corp.acme.example",
	avDNSTreeName:     "acme.example",
}

func TestNegotiateMessage(t *testing.T) {
	m := negotiateMessage()
	if len(m) != 40 || !bytes.Equal(m[:8], ntlmSignature) || binary.LittleEndian.Uint32(m[8:]) != 1 ||
		binary.LittleEndian.Uint32(m[12:]) != negotiateFlags {
		t.Errorf("negotiate = % x", m)
	}
	// no domain and no workstation are named
	if !bytes.Equal(m[16:32], make([]byte, 16)) {
		t.Errorf("the negotiate names a domain or workstation: % x", m[16:32])
	}
}

// A challenge's names and version are read, wherever it sits in the
// answer that carries it.
func TestParseChallenge(t *testing.T) {
	msg := testChallenge(acmeNames)
	info, err := parseChallenge(findChallenge(append([]byte("framing NTLMSSP\x00\x01\x00\x00\x00 more "), msg...)))
	if err != nil {
		t.Fatal(err)
	}
	want := serverInfo{NetBIOSComputer: "WEB01", NetBIOSDomain: "ACME", DNSComputer: "web01.corp.acme.example",
		DNSDomain: "corp.acme.example", DNSTree: "acme.example", OSVersion: "10.0.20348"}
	if info != want {
		t.Errorf("info = %+v, want %+v", info, want)
	}

	if _, err := parseChallenge(negotiateMessage()); err == nil {
		t.Error("a negotiate message was read as a challenge")
	}
	if findChallenge([]byte("no NTLM here")) != nil {
		t.Error("a challenge was found where there is none")
	}
	bad := testChallenge(acmeNames)
	binary.LittleEndian.PutUint16(bad[40:], 0xffff)
	if _, err := parseChallenge(bad); err == nil {
		t.Error("target information past the message was read")
	}
}

// Only DNS names are kept, each once, lowercased: the host's as hostname,
// the domain's and the forest's as domain.
func TestSelfNames(t *testing.T) {
	got := selfNames(serverInfo{NetBIOSComputer: "WEB01", DNSComputer: "WEB01.Corp.Acme.Example.",
		DNSDomain: "corp.acme.example", DNSTree: "corp.acme.example"})
	if len(got["hostname"]) != 1 || got["hostname"][0] != "web01.corp.acme.example" ||
		len(got["domain"]) != 1 || got["domain"][0] != "corp.acme.example" {
		t.Errorf("names = %v", got)
	}
	if got := selfNames(serverInfo{DNSComputer: "WEB01", DNSDomain: "192.0.2.7"}); len(got) != 0 {
		t.Errorf("a NetBIOS name or an address was kept: %v", got)
	}
}

// The SPNEGO and CredSSP wrappers are well-formed DER around the token.
func TestWrappers(t *testing.T) {
	token := negotiateMessage()
	for name, msg := range map[string][]byte{"spnego": spnegoInit(token), "tsrequest": tsRequest(token)} {
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(msg, &raw)
		if err != nil || len(rest) != 0 {
			t.Errorf("%s is not one DER element: %v (%d left)", name, err, len(rest))
		}
		if !bytes.Contains(msg, token) {
			t.Errorf("%s does not carry the token", name)
		}
	}
	long := der(0x04, make([]byte, 300))
	if len(long) != 304 || long[1] != 0x82 {
		t.Errorf("a long element is encoded as % x", long[:4])
	}
}
