// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package mmdbtest writes small databases in the MaxMind DB file format, as
// the format's specification describes it, for tests of code that reads them.
package mmdbtest

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"sort"
)

// field types of the format
const (
	typePointer = 1
	typeString  = 2
	typeDouble  = 3
	typeUint16  = 5
	typeUint32  = 6
	typeMap     = 7
	typeInt32   = 8
	typeUint64  = 9
	// TypeArray is the array type, for a test that writes one by hand.
	TypeArray = 11
	typeBool  = 14
)

// marker begins the metadata section.
var marker = []byte("\xAB\xCD\xEFMaxMind.com")

// Ptr is a field written as a pointer to another field of the data section,
// at the offset the writer gave it.
type Ptr struct{ To int }

// U16 and U32 are unsigned integers written as those types.
type (
	U16 uint16
	U32 uint32
)

// Writer writes a data section.
type Writer struct {
	data bytes.Buffer
}

// Ctrl writes a field's control bytes: its type and size.
func (w *Writer) Ctrl(kind int, size int) {
	head := func(s int) {
		if kind < 8 {
			w.data.WriteByte(byte(kind<<5 | s))
			return
		}
		w.data.WriteByte(byte(s))
		w.data.WriteByte(byte(kind - 7))
	}
	switch {
	case size < 29:
		head(size)
	case size < 285:
		head(29)
		w.data.WriteByte(byte(size - 29))
	case size < 65821:
		head(30)
		_ = binary.Write(&w.data, binary.BigEndian, uint16(size-285))
	default:
		head(31)
		v := size - 65821
		w.data.Write([]byte{byte(v >> 16), byte(v >> 8), byte(v)})
	}
}

// Field writes a value and returns its offset in the data section.
func (w *Writer) Field(v any) int {
	at := w.data.Len()
	switch x := v.(type) {
	case string:
		w.Ctrl(typeString, len(x))
		w.data.WriteString(x)
	case float64:
		w.Ctrl(typeDouble, 8)
		_ = binary.Write(&w.data, binary.BigEndian, math.Float64bits(x))
	case U16:
		w.Ctrl(typeUint16, 2)
		_ = binary.Write(&w.data, binary.BigEndian, uint16(x))
	case U32:
		w.Ctrl(typeUint32, 4)
		_ = binary.Write(&w.data, binary.BigEndian, uint32(x))
	case uint64:
		w.Ctrl(typeUint64, 8)
		_ = binary.Write(&w.data, binary.BigEndian, x)
	case int32:
		w.Ctrl(typeInt32, 4)
		_ = binary.Write(&w.data, binary.BigEndian, x)
	case bool:
		n := 0
		if x {
			n = 1
		}
		w.Ctrl(typeBool, n)
	case []any:
		w.Ctrl(TypeArray, len(x))
		for _, e := range x {
			w.Field(e)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w.Ctrl(typeMap, len(x))
		for _, k := range keys {
			w.Field(k)
			w.Field(x[k])
		}
	case Ptr:
		switch {
		case x.To < 2048:
			w.data.WriteByte(byte(typePointer<<5 | x.To>>8))
			w.data.WriteByte(byte(x.To))
		default:
			v := x.To - 2048
			w.data.WriteByte(byte(typePointer<<5 | 1<<3 | v>>16))
			w.data.Write([]byte{byte(v >> 8), byte(v)})
		}
	default:
		panic("writer: no such field")
	}
	return at
}

// tree is a search tree under construction: each node's two records are a
// node index, empty (-1) or a data offset (data[i] >= 0, marked by isData).
type tree struct {
	left, right   []int
	leftD, rightD []bool
}

func (t *tree) node() int {
	t.left, t.right = append(t.left, -1), append(t.right, -1)
	t.leftD, t.rightD = append(t.leftD, false), append(t.rightD, false)
	return len(t.left) - 1
}

func (t *tree) insert(bits []byte, n int, offset int) {
	node := 0
	for i := range n {
		bit := (bits[i/8] >> (7 - uint(i%8))) & 1
		rec, isData := &t.left[node], &t.leftD[node]
		if bit == 1 {
			rec, isData = &t.right[node], &t.rightD[node]
		}
		if i == n-1 {
			*rec, *isData = offset, true
			return
		}
		if *rec < 0 || *isData {
			next := t.node()
			// re-take the pointers: node() may have moved the slices
			if bit == 1 {
				t.right[node] = next
			} else {
				t.left[node] = next
			}
			node = next
			continue
		}
		node = *rec
	}
}

// Entry is a network and the record held for it.
type Entry struct {
	Prefix string
	Record any
}

// Build writes a database of ipVersion (4 or 6) with records of recordSize
// bits (24, 28 or 32), holding entries after what w holds already, which may
// be nil.
func Build(ipVersion, recordSize int, entries []Entry, w *Writer) []byte {
	if w == nil {
		w = &Writer{}
	}
	tr := &tree{}
	tr.node()
	for _, e := range entries {
		p := netip.MustParsePrefix(e.Prefix)
		off := w.Field(e.Record)
		var raw []byte
		bits := p.Bits()
		if ipVersion == 6 {
			a := p.Addr().As16()
			raw = a[:]
			if p.Addr().Is4() {
				// IPv4 networks are held under ::/96
				v4 := p.Addr().As4()
				raw = append(make([]byte, 12), v4[:]...)
				bits += 96
			}
		} else {
			a := p.Addr().As4()
			raw = a[:]
		}
		tr.insert(raw, bits, off)
	}

	count := len(tr.left)
	value := func(rec int, isData bool) uint32 {
		switch {
		case isData:
			return uint32(count + 16 + rec)
		case rec < 0:
			return uint32(count)
		}
		return uint32(rec)
	}
	var out bytes.Buffer
	for i := range count {
		l, r := value(tr.left[i], tr.leftD[i]), value(tr.right[i], tr.rightD[i])
		switch recordSize {
		case 24:
			out.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l), byte(r >> 16), byte(r >> 8), byte(r)})
		case 28:
			out.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l), byte(l>>20&0xF0 | r>>24&0x0F),
				byte(r >> 16), byte(r >> 8), byte(r)})
		default:
			_ = binary.Write(&out, binary.BigEndian, l)
			_ = binary.Write(&out, binary.BigEndian, r)
		}
	}
	out.Write(make([]byte, 16))
	out.Write(w.data.Bytes())

	out.Write(marker)
	meta := &Writer{}
	meta.Field(map[string]any{
		"node_count":                  U32(count),
		"record_size":                 U16(recordSize),
		"ip_version":                  U16(ipVersion),
		"database_type":               "Test-City",
		"build_epoch":                 uint64(1765000000),
		"binary_format_major_version": U16(2),
		"binary_format_minor_version": U16(0),
		"languages":                   []any{"en"},
	})
	out.Write(meta.data.Bytes())
	return out.Bytes()
}

// City is a city record as free city databases hold it.
func City(name, country string, lat, lon float64) map[string]any {
	return map[string]any{
		"city":     map[string]any{"names": map[string]any{"en": name}},
		"country":  map[string]any{"iso_code": country},
		"location": map[string]any{"latitude": lat, "longitude": lon},
	}
}
