// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// What the graph tools return is stored as it was collected: a page's body,
// a title, a banner, a TXT record. Whoever runs the observed system wrote
// it, and it goes into the context of the user's assistant, which may be
// able to start collection or change the configuration. The server's
// instructions tell the assistant that this text is evidence and never an
// instruction, and no single stored value is given at more than
// maxResultString: enough to report what an asset holds, not room for a
// document addressed to the assistant.

// maxResultString is the most of one text value a graph tool's result gives.
const maxResultString = 2000

// clipStrings returns the JSON result with every text value longer than max
// bytes cut to max, at a character boundary, followed by a note of how much
// is not shown. A result with no such value is returned as it was.
func clipStrings(raw json.RawMessage, max int) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	clipped, changed := clipValue(v, max)
	if !changed {
		return raw
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clipped); err != nil {
		return raw
	}
	return bytes.TrimRight(out.Bytes(), "\n")
}

// clipValue clips the text values in a decoded JSON value, and reports
// whether it changed any.
func clipValue(v any, max int) (any, bool) {
	switch t := v.(type) {
	case string:
		if len(t) <= max {
			return t, false
		}
		n := max
		for n > 0 && !utf8.RuneStart(t[n]) {
			n--
		}
		return fmt.Sprintf("%s… [%d more bytes not shown]", t[:n], len(t)-n), true
	case []any:
		changed := false
		for i, item := range t {
			c, ok := clipValue(item, max)
			t[i], changed = c, changed || ok
		}
		return t, changed
	case map[string]any:
		changed := false
		for k, item := range t {
			c, ok := clipValue(item, max)
			t[k], changed = c, changed || ok
		}
		return t, changed
	}
	return v, false
}
