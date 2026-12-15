// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"io"
)

// plainWriter writes a text report for a terminal. The report prints stored
// text (page titles, banners, names in certificates and registrations),
// which whoever runs the observed system wrote, and a terminal obeys the
// control characters in what it is given: an escape sequence can recolor,
// retitle or rewrite what the user reads. So every control character is left
// out but the line feed and the tab: the C0 controls (the escape and the
// carriage return among them), DEL, and the C1 controls U+0080 to U+009F.
// JSON output needs none of this; its encoder escapes them.
type plainWriter struct {
	w io.Writer
	// held is set when the last byte written was 0xC2, which begins a C1
	// control when a byte from 0x80 to 0x9F follows it
	held bool
}

func (p *plainWriter) Write(b []byte) (int, error) {
	out := make([]byte, 0, len(b)+1)
	for _, c := range b {
		if p.held {
			p.held = false
			if c >= 0x80 && c <= 0x9f {
				continue
			}
			out = append(out, 0xc2)
		}

		switch {
		case c == 0xc2:
			p.held = true
		case c == '\n' || c == '\t':
			out = append(out, c)
		case c < 0x20 || c == 0x7f:
			// a control character
		default:
			out = append(out, c)
		}
	}

	if _, err := p.w.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// writeJSON writes v as indented JSON and a line feed.
func writeJSON(out io.Writer, v any) error {
	pretty, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(out, string(pretty))
	return err
}
