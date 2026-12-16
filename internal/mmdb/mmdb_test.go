// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mmdb

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/mmdb/mmdbtest"
)

func reader(t *testing.T, db []byte) *Reader {
	t.Helper()
	r, err := New(bytes.NewReader(db), int64(len(db)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func lookup(t *testing.T, r *Reader, ip string) (any, netip.Prefix, bool) {
	t.Helper()
	rec, network, found, err := r.Lookup(netip.MustParseAddr(ip))
	if err != nil {
		t.Fatalf("%s: %v", ip, err)
	}
	return rec, network, found
}

// Every record size and both tree kinds answer with the record of the
// network that holds the address, and with the network.
func TestLookupFindsTheNetwork(t *testing.T) {
	for _, version := range []int{4, 6} {
		for _, size := range []int{24, 28, 32} {
			entries := []mmdbtest.Entry{
				{Prefix: "198.51.100.0/24", Record: mmdbtest.City("Anytown", "US", 42.1, -75.2)},
				{Prefix: "203.0.113.128/25", Record: mmdbtest.City("Othertown", "CA", 45.5, -73.5)},
			}
			if version == 6 {
				entries = append(entries, mmdbtest.Entry{Prefix: "2001:db8:1::/48", Record: mmdbtest.City("Elsewhere", "GB", 51.5, -0.1)})
			}
			r := reader(t, mmdbtest.Build(version, size, entries, nil))

			rec, network, found := lookup(t, r, "198.51.100.7")
			if !found || Path(rec, "city", "names", "en") != "Anytown" ||
				Path(rec, "location", "latitude") != 42.1 || network.String() != "198.51.100.0/24" {
				t.Fatalf("v%d/%d: %v %v %v", version, size, found, rec, network)
			}
			if rec, network, found = lookup(t, r, "203.0.113.200"); !found ||
				Path(rec, "country", "iso_code") != "CA" || network.String() != "203.0.113.128/25" {
				t.Fatalf("v%d/%d: %v %v %v", version, size, found, rec, network)
			}
			if _, _, found = lookup(t, r, "203.0.113.5"); found {
				t.Fatalf("v%d/%d: an address outside every network was found", version, size)
			}
			if version == 6 {
				if rec, _, found = lookup(t, r, "2001:db8:1::5"); !found ||
					Path(rec, "city", "names", "en") != "Elsewhere" {
					t.Fatalf("v6/%d: %v %v", size, found, rec)
				}
				if _, _, found = lookup(t, r, "::ffff:198.51.100.9"); !found {
					t.Fatalf("v6/%d: a mapped IPv4 address was not found", size)
				}
			} else if _, _, found = lookup(t, r, "2001:db8:1::5"); found {
				t.Fatalf("v4/%d: an IPv6 address was found in an IPv4 database", size)
			}
		}
	}
}

// The metadata is read, and every field type and pointers decode.
func TestRecordsDecode(t *testing.T) {
	w := &mmdbtest.Writer{}
	shared := w.Field("shared value")
	rec := map[string]any{
		"text":   mmdbtest.Ptr{To: shared},
		"double": 1.5,
		"u16":    mmdbtest.U16(7),
		"u32":    mmdbtest.U32(70000),
		"u64":    uint64(1) << 40,
		"i32":    int32(-5),
		"yes":    true,
		"no":     false,
		"list":   []any{"a", mmdbtest.Ptr{To: shared}},
		"long":   string(bytes.Repeat([]byte("x"), 300)),
	}
	r := reader(t, mmdbtest.Build(6, 28, []mmdbtest.Entry{{Prefix: "192.0.2.0/24", Record: rec}}, w))
	if r.Metadata.DatabaseType != "Test-City" || r.Metadata.RecordSize != 28 || r.Metadata.IPVersion != 6 ||
		r.Metadata.BuildEpoch != 1765000000 {
		t.Fatalf("metadata %+v", r.Metadata)
	}
	got, _, found := lookup(t, r, "192.0.2.1")
	if !found {
		t.Fatal("not found")
	}
	want := map[string]any{"text": "shared value", "double": 1.5, "u16": uint64(7), "u32": uint64(70000),
		"u64": uint64(1) << 40, "i32": int64(-5), "yes": true, "no": false}
	for k, v := range want {
		if Path(got, k) != v {
			t.Errorf("%s = %#v, want %#v", k, Path(got, k), v)
		}
	}
	if Path(got, "list", 1) != "shared value" || len(asString(Path(got, "long"))) != 300 {
		t.Errorf("list or long string: %#v", got)
	}
	if Path(got, "list", 5) != nil || Path(got, "text", "x") != nil {
		t.Error("a path past the record was not nil")
	}
}

// Damaged and hostile files are refused with an error, never a panic.
func TestDamagedFilesAreRefused(t *testing.T) {
	good := mmdbtest.Build(4, 24, []mmdbtest.Entry{{Prefix: "198.51.100.0/24", Record: mmdbtest.City("Anytown", "US", 42.1, -75.2)}}, nil)

	if _, err := New(bytes.NewReader([]byte("not a database")), 14); !errors.Is(err, ErrFormat) {
		t.Errorf("no marker: %v", err)
	}
	for cut := 0; cut < len(good); cut++ {
		// every truncation is refused or answers; none panics
		r, err := New(bytes.NewReader(good[:cut]), int64(cut))
		if err == nil {
			_, _, _, _ = r.Lookup(netip.MustParseAddr("198.51.100.1"))
		}
	}
	for i := range good {
		// every single damaged byte is refused or answers; none panics
		bad := bytes.Clone(good)
		bad[i] ^= 0xFF
		if r, err := New(bytes.NewReader(bad), int64(len(bad))); err == nil {
			_, _, _, _ = r.Lookup(netip.MustParseAddr("198.51.100.1"))
		}
	}

	// a record that nests itself through pointers ends at the depth limit
	w := &mmdbtest.Writer{}
	w.Ctrl(mmdbtest.TypeArray, 1)
	w.Field(mmdbtest.Ptr{To: 0})
	loop := mmdbtest.Build(4, 24, nil, w)
	r := reader(t, loop)
	d := decoder{r: r, base: r.dataStart, end: r.dataEnd}
	if _, _, err := d.decode(r.dataStart, 0); !errors.Is(err, ErrFormat) {
		t.Errorf("a self-nesting record: %v", err)
	}
}

// Open reads a database from a file and Close closes it.
func TestOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.mmdb")
	db := mmdbtest.Build(6, 24, []mmdbtest.Entry{{Prefix: "198.51.100.0/24", Record: mmdbtest.City("Anytown", "US", 42.1, -75.2)}}, nil)
	if err := os.WriteFile(path, db, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, found := lookup(t, r, "198.51.100.1"); !found {
		t.Error("not found")
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Error("a missing file opened")
	}
}
