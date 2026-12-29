// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ssh_probes

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The identification line a server sent is kept within its bound, and is
// text when what the server sent was: a line cut at the bound is not left
// with half a character. The seeds run with the other tests, and
// `go test -fuzz=FuzzBanner` searches on.
func FuzzBanner(f *testing.F) {
	f.Add("SSH-2.0-OpenSSH_9.6\r\n")
	f.Add("welcome\r\nSSH-2.0-example\r\n")
	f.Add("SSH-2.0-" + strings.Repeat("é", 200) + "\r\n")
	f.Add("SSH-2.0-" + strings.Repeat("x", 246) + "日本\n")
	f.Add("SSH-\xff\xfe\n")
	f.Add("no identification")
	f.Add("")

	f.Fuzz(func(t *testing.T, sent string) {
		c := &bannerConn{}
		c.buf.WriteString(sent)
		line := c.banner()
		if line == "" {
			return
		}
		if !strings.HasPrefix(line, "SSH-") {
			t.Fatalf("%q is no identification line", line)
		}
		if len(line) > maxBanner {
			t.Fatalf("a line of %d bytes, past the bound of %d", len(line), maxBanner)
		}
		if utf8.ValidString(sent) && !utf8.ValidString(line) {
			t.Fatalf("text was cut inside a character: %q", line)
		}
	})
}
