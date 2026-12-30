// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"context"
	"encoding/binary"
	"io"
	"net"
)

// RDP's negotiation (MS-RDPBCGR 2.2.1.1 and 2.2.1.2): the protocols asked
// for, and those that carry CredSSP.
const (
	rdpProtocolSSL      = 0x01
	rdpProtocolHybrid   = 0x02
	rdpProtocolHybridEx = 0x08
)

// rdpChallenge asks an RDP server that uses network level authentication:
// it negotiates CredSSP, completes the TLS handshake and sends the first
// TSRequest (MS-CSSP 3.1.5).
func rdpChallenge(ctx context.Context, conn net.Conn) ([]byte, error) {
	request := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, rdpProtocolSSL | rdpProtocolHybrid, 0x00, 0x00, 0x00}
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 0x03 {
		return nil, errUnexpected
	}
	size := int(binary.BigEndian.Uint16(head[2:4]))
	if size < 19 || size > 1024 {
		return nil, errUnexpected
	}
	rest := make([]byte, size-4)
	if _, err := io.ReadFull(conn, rest); err != nil || rest[1] != 0xd0 {
		return nil, errUnexpected
	}
	// the negotiation response follows the 7-byte connection confirm
	neg := rest[7:]
	if len(neg) < 8 || neg[0] != 0x02 {
		return nil, errNoNTLM
	}
	selected := binary.LittleEndian.Uint32(neg[4:8])
	if selected&(rdpProtocolHybrid|rdpProtocolHybridEx) == 0 {
		return nil, errNoNTLM
	}

	tc, err := startTLS(ctx, conn)
	if err != nil {
		return nil, err
	}
	if _, err := tc.Write(tsRequest(negotiateMessage())); err != nil {
		return nil, err
	}
	answer := make([]byte, 4096)
	n, err := io.ReadAtLeast(tc, answer, 2)
	if ch := findChallenge(answer[:n]); ch != nil {
		return ch, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errNoNTLM
}

// smb2Header is an SMB2 header (MS-SMB2 2.2.1.2) for command.
func smb2Header(command uint16, messageID uint64) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits asked for
	binary.LittleEndian.PutUint64(h[24:], messageID)
	binary.LittleEndian.PutUint32(h[32:], 0xfeff)
	return h
}

// smbNegotiate is an SMB2 NEGOTIATE (MS-SMB2 2.2.3) offering the dialects
// 2.0.2 to 3.0.2.
func smbNegotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(body[0:], 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:], 1) // signing enabled
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(body[36+2*i:], d)
	}
	return append(smb2Header(0x0000, 0), body...)
}

// smbSessionSetup is an SMB2 SESSION_SETUP (MS-SMB2 2.2.5) carrying
// security, a GSS token.
func smbSessionSetup(security []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 25)
	body[3] = 1 // signing enabled
	binary.LittleEndian.PutUint16(body[12:], 64+24)
	binary.LittleEndian.PutUint16(body[14:], uint16(len(security)))
	return append(append(smb2Header(0x0001, 1), body...), security...)
}

// smbFrame adds the 4-byte session header SMB2 over TCP carries (MS-SMB2
// 2.1).
func smbFrame(msg []byte) []byte {
	return append([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// readSMB reads one framed SMB2 message.
func readSMB(conn net.Conn) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	size := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
	if size < 64 || size > maxAnswer {
		return nil, errUnexpected
	}
	msg := make([]byte, size)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return nil, err
	}
	if string(msg[:4]) != "\xfeSMB" {
		return nil, errUnexpected
	}
	return msg, nil
}

// smbChallenge asks an SMB server: it negotiates a dialect and sends a
// session setup carrying NTLM in SPNEGO, whose answer carries the
// CHALLENGE.
func smbChallenge(conn net.Conn) ([]byte, error) {
	if _, err := conn.Write(smbFrame(smbNegotiate())); err != nil {
		return nil, err
	}
	msg, err := readSMB(conn)
	if err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(msg[8:12]) != 0 {
		return nil, errUnexpected
	}
	if _, err := conn.Write(smbFrame(smbSessionSetup(spnegoInit(negotiateMessage())))); err != nil {
		return nil, err
	}
	if msg, err = readSMB(conn); err != nil {
		return nil, err
	}
	if ch := findChallenge(msg); ch != nil {
		return ch, nil
	}
	return nil, errNoNTLM
}
