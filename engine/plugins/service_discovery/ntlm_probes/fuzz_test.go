// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bytes"
	"testing"
	"unicode/utf8"
)

// The readers below take what a server on the network sent. Each fuzz test
// holds its reader to what the probes rely on, whatever the bytes; the
// seeds run with the other tests, and `go test -fuzz=<name>` searches on.

// A CHALLENGE is found only where its signature is, and whatever follows
// it is read without reaching past the message: the names are text.
func FuzzParseChallenge(f *testing.F) {
	whole := testChallenge(acmeNames)
	f.Add(whole)
	f.Add(spnegoInit(whole))
	f.Add(tsRequest(whole))
	f.Add(whole[:48])
	// target information at offsets past the message: past an int32, and
	// near its end, where adding the length wraps on a 32-bit system
	f.Add(append(append([]byte{}, whole[:40]...), 0xff, 0xff, 0, 0, 0xff, 0xff, 0xff, 0xff))
	f.Add(append(append([]byte{}, whole[:40]...), 0xff, 0xff, 0, 0, 0xff, 0xff, 0xff, 0x7f))
	f.Add([]byte("NTLMSSP\x00\x02\x00\x00\x00"))
	f.Add([]byte("NTLMSSP\x00NTLMSSP\x00\x02\x00\x00\x00"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg := findChallenge(data)
		if msg != nil && (!bytes.HasPrefix(msg, ntlmSignature) || !bytes.HasSuffix(data, msg)) {
			t.Fatalf("the challenge found is not a signed part of the answer")
		}
		for _, m := range [][]byte{msg, data} {
			info, err := parseChallenge(m)
			if err != nil {
				continue
			}
			for _, s := range []string{info.NetBIOSComputer, info.NetBIOSDomain, info.DNSComputer, info.DNSDomain,
				info.DNSTree, info.OSVersion} {
				if !utf8.ValidString(s) {
					t.Fatalf("a name is not text: %q", s)
				}
				if len(s) > 2*len(m) {
					t.Fatalf("a name of %d bytes from a message of %d", len(s), len(m))
				}
			}
		}
	})
}

// A TDS message is read packet by packet and never beyond the bound on one
// answer, and its PRELOGIN options are read within it.
func FuzzReadTDS(f *testing.F) {
	f.Add(preloginAnswer(encryptNotSupported))
	f.Add(sspiAnswer())
	f.Add([]byte{tdsReply, 0, 0, 8, 0, 0, 1, 0, tdsReply, 1, 0, 9, 0, 0, 1, 0, 0x01})
	f.Add([]byte{tdsReply, 1, 0, 7, 0, 0, 1, 0})
	f.Add([]byte{tdsReply, 1, 0xff, 0xff, 0, 0, 1, 0})
	f.Add([]byte{0x01, 0xff, 0xff, 0x00, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, payload, err := readTDS(bytes.NewReader(data))
		if err == nil && len(payload) > maxAnswer {
			t.Fatalf("a message of %d bytes was read, past the bound of %d", len(payload), maxAnswer)
		}
		if err == nil && len(payload) > len(data) {
			t.Fatalf("a message of %d bytes was read from %d", len(payload), len(data))
		}
		_, _ = preloginEncryption(payload)
		_, _ = preloginEncryption(data)
		_, _ = mssqlAnswer(bytes.NewReader(data))
	})
}
