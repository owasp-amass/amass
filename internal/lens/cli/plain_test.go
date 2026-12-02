// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"fmt"
	"testing"
)

// A text report keeps its lines, tabs and every printable character, in any
// language, and loses the control characters stored text may hold, however
// the writes are split.
func TestPlainWriterLeavesOutControlCharacters(t *testing.T) {
	var out bytes.Buffer
	w := &plainWriter{w: &out}

	title := "Portal\x1b]0;renamed\x07 \x1b[31mred\x1b[0m\rover\u009b2J café Âge 日本\x7f"
	if n, err := fmt.Fprintf(w, "title:\t%s\n", title); err != nil || n != len("title:\t"+title+"\n") {
		t.Fatalf("wrote %d, %v", n, err)
	}
	// a C1 control and an ordinary two-byte character, each split across writes
	for _, part := range [][]byte{{0xc2}, {0x9b, 'x', 0xc3}, {0xa9, 0xc2}, {0xa9, '\n'}} {
		if _, err := w.Write(part); err != nil {
			t.Fatal(err)
		}
	}

	want := "title:\tPortal]0;renamed [31mred[0mover2J café Âge 日本\nxé©\n"
	if got := out.String(); got != want {
		t.Errorf("wrote %q, want %q", got, want)
	}
}
