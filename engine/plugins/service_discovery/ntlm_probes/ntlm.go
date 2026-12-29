// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ntlmSignature starts every NTLM message.
var ntlmSignature = []byte("NTLMSSP\x00")

// negotiateFlags are the client's flags in the NEGOTIATE message: Unicode
// and OEM strings, the target's name and information requested, NTLM with
// extended session security, version information, 128- and 56-bit keys.
// (MS-NLMP 2.2.2.5)
const negotiateFlags = 0xe2088297

// negotiateMessage is an NTLM NEGOTIATE message (MS-NLMP 2.2.1.1) that names
// no domain and no workstation: the first step of a login that is never
// finished, which a server answers with a CHALLENGE describing itself.
func negotiateMessage() []byte {
	msg := make([]byte, 40)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	binary.LittleEndian.PutUint32(msg[12:], negotiateFlags)
	// the domain and workstation fields (16 to 31) are empty; the version
	// (32 to 39) is 10.0 build 17763, NTLM revision 15
	copy(msg[32:], []byte{10, 0, 0x63, 0x45, 0, 0, 0, 15})
	return msg
}

// serverInfo is what a CHALLENGE says about the server that sent it.
type serverInfo struct {
	NetBIOSComputer string `json:"netbios_computer,omitempty"`
	NetBIOSDomain   string `json:"netbios_domain,omitempty"`
	DNSComputer     string `json:"dns_computer,omitempty"`
	DNSDomain       string `json:"dns_domain,omitempty"`
	DNSTree         string `json:"dns_tree,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
}

func (s serverInfo) empty() bool {
	return s.NetBIOSComputer+s.NetBIOSDomain+s.DNSComputer+s.DNSDomain+s.DNSTree == ""
}

// The AV pair identifiers of a CHALLENGE's target information that name
// the server (MS-NLMP 2.2.2.1).
const (
	avEOL             = 0
	avNbComputerName  = 1
	avNbDomainName    = 2
	avDNSComputerName = 3
	avDNSDomainName   = 4
	avDNSTreeName     = 5
)

// flagNegotiateVersion says a CHALLENGE carries the server's version.
const flagNegotiateVersion = 0x02000000

// findChallenge returns the NTLM CHALLENGE message within data, which may
// wrap it in another protocol's framing (SPNEGO, CredSSP, SMB), or nil.
func findChallenge(data []byte) []byte {
	for off := 0; off < len(data); {
		i := bytes.Index(data[off:], ntlmSignature)
		if i < 0 {
			return nil
		}
		msg := data[off+i:]
		if len(msg) >= 12 && binary.LittleEndian.Uint32(msg[8:12]) == 2 {
			return msg
		}
		off += i + len(ntlmSignature)
	}
	return nil
}

// errNotChallenge reports a message that is not an NTLM CHALLENGE.
var errNotChallenge = errors.New("not an NTLM challenge message")

// parseChallenge reads the names and the version a CHALLENGE message
// (MS-NLMP 2.2.1.2) gives for its server.
func parseChallenge(msg []byte) (serverInfo, error) {
	var info serverInfo
	if len(msg) < 48 || !bytes.Equal(msg[:8], ntlmSignature) || binary.LittleEndian.Uint32(msg[8:12]) != 2 {
		return info, errNotChallenge
	}

	flags := binary.LittleEndian.Uint32(msg[20:24])
	if flags&flagNegotiateVersion != 0 && len(msg) >= 56 {
		info.OSVersion = fmt.Sprintf("%d.%d.%d", msg[48], msg[49], binary.LittleEndian.Uint16(msg[50:52]))
	}

	n := int(binary.LittleEndian.Uint16(msg[40:42]))
	off := int(binary.LittleEndian.Uint32(msg[44:48]))
	if n == 0 {
		return info, nil
	}
	// off+n is not added up: where an int is 32 bits the sum of an offset
	// near its range and a length wraps, and would pass
	if off < 0 || off > len(msg) || n > len(msg)-off {
		return info, fmt.Errorf("the target information runs past the message")
	}
	pairs := msg[off : off+n]
	for len(pairs) >= 4 {
		id := binary.LittleEndian.Uint16(pairs[0:2])
		size := int(binary.LittleEndian.Uint16(pairs[2:4]))
		if id == avEOL || 4+size > len(pairs) {
			break
		}
		value := utf16le(pairs[4 : 4+size])
		switch id {
		case avNbComputerName:
			info.NetBIOSComputer = value
		case avNbDomainName:
			info.NetBIOSDomain = value
		case avDNSComputerName:
			info.DNSComputer = value
		case avDNSDomainName:
			info.DNSDomain = value
		case avDNSTreeName:
			info.DNSTree = value
		}
		pairs = pairs[4+size:]
	}
	return info, nil
}

// utf16le decodes a little-endian UTF-16 string.
func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

// der encodes one DER element of tag around content; content up to 64 KiB.
func der(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	n := len(body)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, body...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, body...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
	}
}

// The object identifiers of SPNEGO (1.3.6.1.5.5.2) and of NTLM within it
// (1.3.6.1.4.1.311.2.2.10), DER encoded.
var (
	oidSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLM   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// spnegoInit wraps an NTLM message in an SPNEGO NegTokenInit that offers
// only NTLM (RFC 4178 4.2.1), as SMB carries it.
func spnegoInit(token []byte) []byte {
	mechTypes := der(0xa0, der(0x30, oidNTLM))
	mechToken := der(0xa2, der(0x04, token))
	return der(0x60, oidSPNEGO, der(0xa0, der(0x30, mechTypes, mechToken)))
}

// tsRequest wraps an NTLM message in a CredSSP TSRequest of version 2
// (MS-CSSP 2.2.1), as RDP's network level authentication carries it.
func tsRequest(token []byte) []byte {
	version := der(0xa0, der(0x02, []byte{0x02}))
	negoData := der(0x30, der(0xa0, der(0x04, token)))
	return der(0x30, version, der(0xa1, der(0x30, negoData)))
}
