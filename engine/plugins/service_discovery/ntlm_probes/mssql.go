// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"time"
	"unicode/utf16"
)

// TDS (MS-TDS), the protocol of MS-SQL: the packet types this exchange
// uses, and the encryption a PRELOGIN answer can name.
const (
	tdsPrelogin   = 0x12
	tdsLogin7     = 0x10
	tdsReply      = 0x04
	tdsStatusEOM  = 0x01
	tdsHeaderSize = 8
	// encryptNotSupported is the one PRELOGIN encryption value under which
	// the LOGIN7 travels without TLS (MS-TDS 2.2.6.5)
	encryptNotSupported = 0x02
)

// tdsPacket frames payload as one TDS packet of type.
func tdsPacket(typ byte, payload []byte) []byte {
	h := []byte{typ, tdsStatusEOM, 0, 0, 0, 0, 1, 0}
	binary.BigEndian.PutUint16(h[2:], uint16(tdsHeaderSize+len(payload)))
	return append(h, payload...)
}

// readTDS reads one TDS message, every packet up to the one marked as the
// last, and returns its type and its payload.
func readTDS(r io.Reader) (byte, []byte, error) {
	var typ byte
	var payload []byte
	for {
		h := make([]byte, tdsHeaderSize)
		if _, err := io.ReadFull(r, h); err != nil {
			return 0, nil, err
		}
		size := int(binary.BigEndian.Uint16(h[2:4]))
		if size < tdsHeaderSize || len(payload)+size > maxAnswer {
			return 0, nil, errUnexpected
		}
		body := make([]byte, size-tdsHeaderSize)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
		typ, payload = h[0], append(payload, body...)
		if h[1]&tdsStatusEOM != 0 {
			return typ, payload, nil
		}
	}
}

// preloginRequest is a PRELOGIN (MS-TDS 2.2.6.5) asking for no more
// encryption than the login needs.
func preloginRequest() []byte {
	payload := []byte{
		0x00, 0x00, 0x1a, 0x00, 0x06, // version
		0x01, 0x00, 0x20, 0x00, 0x01, // encryption
		0x02, 0x00, 0x21, 0x00, 0x01, // instance
		0x03, 0x00, 0x22, 0x00, 0x04, // thread ID
		0x04, 0x00, 0x26, 0x00, 0x01, // MARS
		0xff,
		0x09, 0x00, 0x00, 0x00, 0x00, 0x00, // version 9.0
		0x00,                   // encryption off: the login is encrypted when the server can
		0x00,                   // the default instance
		0x00, 0x00, 0x00, 0x00, // thread ID
		0x00, // no MARS
	}
	return tdsPacket(tdsPrelogin, payload)
}

// preloginEncryption reads the encryption option of a PRELOGIN answer.
func preloginEncryption(payload []byte) (byte, bool) {
	for i := 0; i+5 <= len(payload) && payload[i] != 0xff; i += 5 {
		if payload[i] != 0x01 {
			continue
		}
		off := int(binary.BigEndian.Uint16(payload[i+1 : i+3]))
		if off < len(payload) {
			return payload[off], true
		}
	}
	return 0, false
}

// login7 is a LOGIN7 (MS-TDS 2.2.6.4) that asks for integrated security
// and carries token, an NTLM message, as its SSPI data, with no user name
// and no password.
func login7(token []byte) []byte {
	const fixed = 94
	host := utf16le16("amass")
	app := utf16le16("amass")

	msg := make([]byte, fixed)
	binary.LittleEndian.PutUint32(msg[4:], 0x74000004) // TDS 7.4
	binary.LittleEndian.PutUint32(msg[8:], 4096)       // packet size
	binary.LittleEndian.PutUint32(msg[12:], 7)         // client version
	msg[24] = 0xe0                                     // option flags 1
	msg[25] = 0x83                                     // option flags 2: integrated security, ODBC
	binary.LittleEndian.PutUint32(msg[32:], 0x409)     // locale

	// the offsets and lengths, in characters, of the variable fields: host
	// name, user name, password, application name, server name, extension,
	// client library, language, database
	off := fixed
	put := func(at int, data []byte) {
		binary.LittleEndian.PutUint16(msg[at:], uint16(off))
		binary.LittleEndian.PutUint16(msg[at+2:], uint16(len(data)/2))
	}
	var data []byte
	fields := [][]byte{host, nil, nil, app, nil, nil, app, nil, nil}
	for i, f := range fields {
		put(36+4*i, f)
		data = append(data, f...)
		off += len(f)
	}
	// the SSPI data, its length in bytes
	binary.LittleEndian.PutUint16(msg[78:], uint16(off))
	binary.LittleEndian.PutUint16(msg[80:], uint16(len(token)))
	// no file to attach and no password to change
	binary.LittleEndian.PutUint16(msg[82:], uint16(off+len(token)))
	binary.LittleEndian.PutUint16(msg[86:], uint16(off+len(token)))

	msg = append(append(msg, data...), token...)
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	return tdsPacket(tdsLogin7, msg)
}

// utf16le16 encodes s as little-endian UTF-16.
func utf16le16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// tdsTunnel carries a TLS handshake inside TDS PRELOGIN packets, as MS-TDS
// 2.2.6.5 requires, and once raw is set passes bytes through as they are.
type tdsTunnel struct {
	net.Conn
	r       *bufio.Reader
	raw     bool
	pending []byte
}

func (t *tdsTunnel) Read(p []byte) (int, error) {
	if t.raw {
		return t.r.Read(p)
	}
	if len(t.pending) == 0 {
		_, payload, err := readTDS(t.r)
		if err != nil {
			return 0, err
		}
		t.pending = payload
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

func (t *tdsTunnel) Write(p []byte) (int, error) {
	if t.raw {
		return t.Conn.Write(p)
	}
	if _, err := t.Conn.Write(tdsPacket(tdsPrelogin, p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// mssqlChallenge asks an MS-SQL server: a PRELOGIN, then a LOGIN7 carrying
// NTLM, inside TLS when the server encrypts the login, whose answer
// carries the CHALLENGE in its SSPI token.
func mssqlChallenge(ctx context.Context, conn net.Conn) ([]byte, error) {
	tunnel := &tdsTunnel{Conn: conn, r: bufio.NewReader(conn), raw: true}
	if _, err := conn.Write(preloginRequest()); err != nil {
		return nil, err
	}
	typ, payload, err := readTDS(tunnel.r)
	if err != nil || typ != tdsReply {
		return nil, errUnexpected
	}
	encryption, ok := preloginEncryption(payload)
	if !ok {
		return nil, errUnexpected
	}

	login := login7(negotiateMessage())
	if encryption == encryptNotSupported {
		if _, err := conn.Write(login); err != nil {
			return nil, err
		}
		return mssqlAnswer(tunnel.r)
	}

	tunnel.raw = false
	tc := tls.Client(tunnel, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	tunnel.raw = true
	if _, err := tc.Write(login); err != nil {
		return nil, err
	}
	// a server that encrypts only the login answers in the clear; one that
	// encrypts the whole session answers inside TLS
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	first, err := tunnel.r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] == tdsReply {
		return mssqlAnswer(tunnel.r)
	}
	return mssqlAnswer(tc)
}

// mssqlAnswer reads the answer to the LOGIN7 and returns the CHALLENGE in
// it.
func mssqlAnswer(r io.Reader) ([]byte, error) {
	typ, payload, err := readTDS(r)
	if err != nil {
		return nil, err
	}
	if ch := findChallenge(payload); typ == tdsReply && ch != nil {
		return ch, nil
	}
	return nil, errNoNTLM
}
