// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// preloginAnswer is a PRELOGIN answer naming encryption.
func preloginAnswer(encryption byte) []byte {
	payload := []byte{
		0x00, 0x00, 0x0b, 0x00, 0x06,
		0x01, 0x00, 0x11, 0x00, 0x01,
		0xff,
		0x10, 0x00, 0x07, 0xd0, 0x00, 0x00,
		encryption,
	}
	return tdsPacket(tdsReply, payload)
}

// sspiAnswer is a LOGIN7 answer carrying the challenge in an SSPI token.
func sspiAnswer() []byte {
	ch := testChallenge(acmeNames)
	token := []byte{0xed, 0, 0}
	binary.LittleEndian.PutUint16(token[1:], uint16(len(ch)))
	return tdsPacket(tdsReply, append(token, ch...))
}

// mssqlServer answers a PRELOGIN with encryption and then, inside TLS
// unless encryption is not supported, a LOGIN7 carrying NTLM with its
// challenge; encrypted answers inside TLS when the whole session is.
func mssqlServer(t *testing.T, encryption byte, loginOnly bool) string {
	cfg := serverTLS(t)
	return serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		if typ, _, err := readTDS(r); err != nil || typ != tdsPrelogin {
			return
		}
		_, _ = c.Write(preloginAnswer(encryption))

		var login io.Reader = r
		var answer io.Writer = c
		if encryption != encryptNotSupported {
			tunnel := &tdsTunnel{Conn: c, r: r}
			tc := tls.Server(tunnel, cfg)
			if tc.Handshake() != nil {
				return
			}
			tunnel.raw = true
			login = tc
			if !loginOnly {
				answer = tc
			}
		}
		typ, payload, err := readTDS(login)
		if err != nil || typ != tdsLogin7 || !bytes.Contains(payload, negotiateMessage()) {
			return
		}
		// integrated security is asked for, with no user name or password
		if payload[25]&0x80 == 0 || binary.LittleEndian.Uint16(payload[42:44]) != 0 ||
			binary.LittleEndian.Uint16(payload[46:48]) != 0 {
			return
		}
		_, _ = answer.Write(sspiAnswer())
	})
}

func TestMSSQLChallenge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		encryption byte
		loginOnly  bool
	}{
		{"no encryption", encryptNotSupported, false},
		{"the login encrypted", 0x00, true},
		{"the session encrypted", 0x01, false},
		{"encryption required", 0x03, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := mssqlChallenge(context.Background(), dial(t, mssqlServer(t, tc.encryption, tc.loginOnly)))
			checkInfo(t, raw, err)
		})
	}
}

func TestLogin7(t *testing.T) {
	pkt := login7(negotiateMessage())
	if pkt[0] != tdsLogin7 || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		t.Fatalf("packet header % x", pkt[:8])
	}
	msg := pkt[tdsHeaderSize:]
	if int(binary.LittleEndian.Uint32(msg[0:4])) != len(msg) {
		t.Errorf("the LOGIN7 length is %d, the message %d", binary.LittleEndian.Uint32(msg[0:4]), len(msg))
	}
	off, n := int(binary.LittleEndian.Uint16(msg[78:80])), int(binary.LittleEndian.Uint16(msg[80:82]))
	if off+n != len(msg) || !bytes.Equal(msg[off:off+n], negotiateMessage()) {
		t.Errorf("the SSPI data is not the NTLM negotiate")
	}
	if enc, ok := preloginEncryption(preloginAnswer(0x03)[tdsHeaderSize:]); !ok || enc != 0x03 {
		t.Errorf("encryption = %x, %v", enc, ok)
	}
}
