// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dbase

import (
	"testing"
	"unicode/utf8"
)

// A dBASE table is a file a registry publishes: whatever its header claims
// of its fields and records, it is read within the file, every record has
// one value for each field, and every value is text. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzRead(f *testing.F) {
	table := Build([]Field{{Name: "CALLSIGN", Type: 'C', Length: 14}, {Name: "NAME", Type: 'C', Length: 10}},
		[][]string{{"CACM-FM     OP", "Acm\xe9 Inc"}, {"CACM-TV     AP", "Gone"}, {"CACM-DT     OP", ""}}, 1)
	f.Add(table)
	f.Add(table[:len(table)-5])
	f.Add(table[:headerSize+1])
	// more records claimed than the file holds, and a header longer than it
	claimed := append([]byte{}, table...)
	copy(claimed[4:8], []byte{0xff, 0xff, 0xff, 0x7f})
	f.Add(claimed)
	long := append([]byte{}, table...)
	copy(long[8:12], []byte{0xff, 0xff, 0x01, 0x00})
	f.Add(long)
	f.Add([]byte("short"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, b []byte) {
		tab, err := Read(b)
		if err != nil {
			return
		}
		// a record is at least its deletion flag
		if len(tab.Records) > len(b) {
			t.Fatalf("%d records read from %d bytes", len(tab.Records), len(b))
		}
		for _, rec := range tab.Records {
			if len(rec) != len(tab.Fields) {
				t.Fatalf("a record of %d values for %d fields", len(rec), len(tab.Fields))
			}
			for _, v := range rec {
				if !utf8.ValidString(v) {
					t.Fatalf("a value is not text: %q", v)
				}
			}
		}
		_ = tab.Column("name")
	})
}
