// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

type ownText string

func (o ownText) MarshalText() ([]byte, error) { return []byte("text:" + string(o)), nil }

type ownJSON struct {
	Name string `json:"name"`
}

func (o ownJSON) MarshalJSON() ([]byte, error) { return []byte(`{"name":"written by itself"}`), nil }

type embeds struct {
	ownJSONField
	Path string `json:"path"`
}

type ownJSONField struct {
	Name string `json:"name"`
}

type everyField struct {
	Name    string              `json:"name"`
	Empty   string              `json:"empty,omitempty"`
	Number  int                 `json:"number"`
	Zero    int                 `json:"zero"`
	Port    uint16              `json:"port"`
	Address netip.Addr          `json:"address"`
	Own     ownText             `json:"own"`
	Amount  float64             `json:"amount"`
	Exists  bool                `json:"exists"`
	Options []string            `json:"options"`
	Attrs   map[string][]string `json:"attrs"`
	Raw     json.RawMessage     `json:"raw"`
	When    time.Time           `json:"when"`
	Pointer *string             `json:"pointer"`
	Hidden  string              `json:"-"`
	Untold  string
	private string
}

// TestContentStringReadsFieldsAsJSONDoes: a field read straight from the
// stored asset is what its JSON holds, whatever its type.
func TestContentStringReadsFieldsAsJSONDoes(t *testing.T) {
	text := "pointed at"
	full := everyField{Name: "www.example.com <&> é", Number: -7, Port: 443, Address: netip.MustParseAddr("192.0.2.1"),
		Own: "x", Amount: 1.5, Exists: true, Options: []string{"a"}, Attrs: map[string][]string{"b": {"c"}},
		Raw: json.RawMessage(`"raw text"`), When: time.Unix(1, 0).UTC(), Pointer: &text, Hidden: "hidden", Untold: "u",
		private: "p"}
	keys := []string{"name", "empty", "number", "zero", "port", "address", "own", "amount", "exists", "options", "attrs", "raw",
		"when", "pointer", "-", "Hidden", "Untold", "private", "missing"}
	for name, content := range map[string]any{"a pointer": &full, "a value": full, "no fields set": &everyField{},
		"a map": map[string]any{"name": "mapped", "number": 12}, "its own JSON": ownJSON{Name: "field"},
		"an embedded struct": embeds{ownJSONField: ownJSONField{Name: "embedded"}, Path: "/"}, "nothing": nil,
		"a nil pointer": (*everyField)(nil), "text": "just text"} {
		a := Asset{Content: content}
		for i, key := range keys {
			if got, want := ContentString(a, key), jsonString(content, []string{key}); got != want {
				t.Errorf("%s: %s = %q, its JSON holds %q", name, key, got, want)
			}
			// the first of several that is not empty
			if got, want := ContentString(a, keys[i:]...), jsonString(content, keys[i:]); got != want {
				t.Errorf("%s: the first of %v = %q, its JSON holds %q", name, keys[i:], got, want)
			}
		}
	}
}
