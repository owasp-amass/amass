// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// What a port answered is read against every greeting and every hello's
// answer in the catalogs, whatever the bytes, and what is kept of it is
// text: printable characters, and every other byte written as \xNN. The
// seeds run with the other tests, and `go test -fuzz=FuzzRecognize`
// searches on.
func FuzzRecognize(f *testing.F) {
	for _, seed := range []string{
		"SSH-2.0-OpenSSH_9.6\r\n",
		"220 mail.example.com ESMTP ready\r\n",
		"+OK POP3 ready\r\n",
		"* OK IMAP4rev1 ready\r\n",
		"HTTP/1.1 400 Bad Request\r\nServer: example\r\n\r\n",
		"\x00\x00\x00\x00",
		"\xff\xfd\x18\xff\xfd\x20",
		"RFB 003.008\n",
		"\xc3\x28 \xe2\x82 text \x7f\x1b[31m",
		"",
	} {
		f.Add(993, []byte(seed), true)
		f.Add(22, []byte(seed), false)
	}

	c, err := loadCatalog()
	if err != nil {
		f.Fatal(err)
	}
	hellos, err := loadHellos()
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, port int, data []byte, tls bool) {
		out := printable(data)
		if !utf8.ValidString(out) {
			t.Fatalf("what is kept is not text: %q", out)
		}
		for _, r := range out {
			if !unicode.IsPrint(r) && r != '\r' && r != '\n' && r != '\t' {
				t.Fatalf("what is kept holds the unprintable %U: %q", r, out)
			}
		}
		if out != strings.TrimRight(out, "\r\n\t ") {
			t.Fatalf("what is kept ends in white space: %q", out)
		}
		if len([]rune(latin1(data))) != len(data) {
			t.Fatalf("a byte was lost reading %q", data)
		}

		answers := []heard{{data: data, tls: tls}}
		for i := range hellos.Hellos {
			answers = append(answers, heard{data: data, tls: tls, hello: &hellos.Hellos[i]})
		}
		for _, h := range answers {
			serviceType, output, ok := c.recognize(port, h)
			switch {
			case !ok && (serviceType != "" || output != ""):
				t.Fatalf("an answer that is not recognized was named %q", serviceType)
			case ok && serviceType == "":
				t.Fatalf("an answer was recognized as nothing")
			case ok && output != out:
				t.Fatalf("what is kept of a recognized answer differs: %q and %q", output, out)
			case len(data) == 0 && ok != tls:
				t.Fatalf("a silent port was recognized as %q", serviceType)
			}
			_ = c.knows(port, h)
		}
	})
}
