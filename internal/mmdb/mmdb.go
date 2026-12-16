// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package mmdb reads IP address databases in the MaxMind DB file format, the
// open format that free IP geolocation databases are published in. It is
// written from the format's public specification
// (https://maxmind.github.io/MaxMind-DB/) and reads a file in place, a few
// bytes at a time, so a database of a hundred megabytes is not held in
// memory.
//
// A file is untrusted input: every offset, size and nesting depth it states is
// checked against the file before it is read.
package mmdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
)

// marker begins the metadata section, near the end of the file.
var marker = []byte("\xAB\xCD\xEFMaxMind.com")

// metadataWindow is how far from the end of the file the marker may start.
const metadataWindow = 128 * 1024

// maxDepth is the deepest nesting of maps and arrays a record may have.
const maxDepth = 32

// ErrFormat says the file is not a database in the format, or is damaged.
var ErrFormat = errors.New("mmdb: not a valid database")

// Metadata is what a database says of itself.
type Metadata struct {
	NodeCount    uint32
	RecordSize   uint16
	IPVersion    uint16
	DatabaseType string
	// BuildEpoch is when the database was built, in seconds since 1970.
	BuildEpoch uint64
}

// Reader looks addresses up in one database.
type Reader struct {
	src      io.ReaderAt
	closer   io.Closer
	Metadata Metadata

	treeSize  int64
	dataStart int64
	// dataEnd is where the data section ends: at the metadata's marker.
	dataEnd int64
	// ipv4Start is the node an IPv4 address's 32 bits are walked from: the
	// root of an IPv4 tree, or the node of ::/96 in an IPv6 tree.
	ipv4Start uint32
}

// Open opens the database in a file.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r, err := New(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r.closer = f
	return r, nil
}

// New reads the database held by src, size bytes long.
func New(src io.ReaderAt, size int64) (*Reader, error) {
	r := &Reader{src: src}

	start := max(size-metadataWindow, 0)
	tail := make([]byte, size-start)
	if _, err := src.ReadAt(tail, start); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	at := bytes.LastIndex(tail, marker)
	if at < 0 {
		return nil, ErrFormat
	}
	metaStart := start + int64(at+len(marker))

	d := decoder{r: r, base: metaStart, end: size}
	v, _, err := d.decode(metaStart, 0)
	if err != nil {
		return nil, err
	}
	meta, ok := v.(map[string]any)
	if !ok {
		return nil, ErrFormat
	}
	r.Metadata = Metadata{
		NodeCount:    uint32(asUint(meta["node_count"])),
		RecordSize:   uint16(asUint(meta["record_size"])),
		IPVersion:    uint16(asUint(meta["ip_version"])),
		DatabaseType: asString(meta["database_type"]),
		BuildEpoch:   asUint(meta["build_epoch"]),
	}

	rs := int64(r.Metadata.RecordSize)
	if rs != 24 && rs != 28 && rs != 32 {
		return nil, fmt.Errorf("%w: record size %d", ErrFormat, rs)
	}
	if v := r.Metadata.IPVersion; v != 4 && v != 6 {
		return nil, fmt.Errorf("%w: IP version %d", ErrFormat, v)
	}
	r.treeSize = rs * 2 / 8 * int64(r.Metadata.NodeCount)
	r.dataStart = r.treeSize + 16
	r.dataEnd = metaStart - int64(len(marker))
	if r.Metadata.NodeCount == 0 || r.dataStart > r.dataEnd {
		return nil, ErrFormat
	}

	if r.Metadata.IPVersion == 6 {
		node := uint32(0)
		for i := 0; i < 96 && node < r.Metadata.NodeCount; i++ {
			if node, err = r.record(node, 0); err != nil {
				return nil, err
			}
		}
		r.ipv4Start = node
	}
	return r, nil
}

// Close closes the file Open opened.
func (r *Reader) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// Lookup returns the record the database holds for an address and the
// network it holds it for. found is false when the database holds nothing for
// it, or holds only IPv4 addresses and it is an IPv6 one.
func (r *Reader) Lookup(ip netip.Addr) (record any, network netip.Prefix, found bool, err error) {
	if !ip.IsValid() {
		return nil, netip.Prefix{}, false, errors.New("mmdb: no address")
	}
	ip = ip.Unmap()

	var raw []byte
	node := uint32(0)
	if ip.Is4() {
		if r.Metadata.IPVersion == 6 {
			node = r.ipv4Start
		}
		a := ip.As4()
		raw = a[:]
	} else {
		if r.Metadata.IPVersion == 4 {
			return nil, netip.Prefix{}, false, nil
		}
		a := ip.As16()
		raw = a[:]
	}

	bits := len(raw) * 8
	depth := 0
	for ; depth < bits && node < r.Metadata.NodeCount; depth++ {
		bit := (raw[depth/8] >> (7 - uint(depth%8))) & 1
		if node, err = r.record(node, bit); err != nil {
			return nil, netip.Prefix{}, false, err
		}
	}

	nodes := r.Metadata.NodeCount
	if node <= nodes {
		// node == nodes: nothing is held; node < nodes: the walk ran out of
		// bits, which a valid tree does not do
		return nil, netip.Prefix{}, false, nil
	}
	// an IPv4 address's network is told in IPv4 terms
	network, err = ip.Prefix(depth)
	if err != nil {
		return nil, netip.Prefix{}, false, err
	}

	at := r.dataStart + int64(node-nodes) - 16
	d := decoder{r: r, base: r.dataStart, end: r.dataEnd}
	record, _, err = d.decode(at, 0)
	if err != nil {
		return nil, netip.Prefix{}, false, err
	}
	return record, network, true, nil
}

// record returns one of a node's two records: the left (bit 0) or the right.
func (r *Reader) record(node uint32, bit byte) (uint32, error) {
	rs := int64(r.Metadata.RecordSize)
	width := rs / 4 // bytes in a node
	off := int64(node) * width
	if off+width > r.treeSize {
		return 0, ErrFormat
	}
	var b [8]byte
	if _, err := r.src.ReadAt(b[:width], off); err != nil {
		return 0, err
	}

	switch rs {
	case 24:
		if bit == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5]), nil
	case 28:
		if bit == 0 {
			return uint32(b[3]&0xF0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return uint32(b[3]&0x0F)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6]), nil
	default:
		if bit == 0 {
			return binary.BigEndian.Uint32(b[0:4]), nil
		}
		return binary.BigEndian.Uint32(b[4:8]), nil
	}
}

// decoder reads the data fields of one section: base is where the section
// starts (pointers count from it), end where it ends.
type decoder struct {
	r         *Reader
	base, end int64
}

const (
	typePointer   = 1
	typeString    = 2
	typeDouble    = 3
	typeBytes     = 4
	typeUint16    = 5
	typeUint32    = 6
	typeMap       = 7
	typeInt32     = 8
	typeUint64    = 9
	typeUint128   = 10
	typeArray     = 11
	typeContainer = 12
	typeEnd       = 13
	typeBool      = 14
	typeFloat     = 15
)

func (d decoder) read(at, n int64) ([]byte, error) {
	if n < 0 || at < d.base || at+n > d.end {
		return nil, ErrFormat
	}
	b := make([]byte, n)
	// a read that returns every byte may still report the end of the file
	if got, err := d.r.src.ReadAt(b, at); int64(got) < n {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// decode returns the field at, and where the next field starts.
func (d decoder) decode(at int64, depth int) (any, int64, error) {
	if depth > maxDepth {
		return nil, 0, fmt.Errorf("%w: nested too deep", ErrFormat)
	}
	b, err := d.read(at, 1)
	if err != nil {
		return nil, 0, err
	}
	ctrl := b[0]
	at++
	kind := int(ctrl >> 5)

	if kind == typePointer {
		target, next, err := d.pointer(ctrl, at)
		if err != nil {
			return nil, 0, err
		}
		if b, err := d.read(target, 1); err != nil || b[0]>>5 == typePointer {
			// a pointer to a pointer is not allowed
			return nil, 0, ErrFormat
		}
		v, _, err := d.decode(target, depth+1)
		return v, next, err
	}

	if kind == 0 {
		ext, err := d.read(at, 1)
		if err != nil {
			return nil, 0, err
		}
		kind = 7 + int(ext[0])
		at++
	}
	size, at, err := d.size(ctrl, at)
	if err != nil {
		return nil, 0, err
	}
	return d.value(kind, size, at, depth)
}

// pointer returns where a pointer field points, and where the field after it
// starts.
func (d decoder) pointer(ctrl byte, at int64) (int64, int64, error) {
	n := int64(ctrl>>3&3) + 1
	b, err := d.read(at, n)
	if err != nil {
		return 0, 0, err
	}
	v := uint64(ctrl & 7)
	var p uint64
	switch n {
	case 1:
		p = v<<8 | uint64(b[0])
	case 2:
		p = (v<<16 | uint64(b[0])<<8 | uint64(b[1])) + 2048
	case 3:
		p = (v<<24 | uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])) + 526336
	default:
		p = uint64(binary.BigEndian.Uint32(b))
	}
	if p > uint64(d.end-d.base) {
		return 0, 0, ErrFormat
	}
	return d.base + int64(p), at + n, nil
}

// size reads a field's size from its control byte and the bytes after it.
func (d decoder) size(ctrl byte, at int64) (int64, int64, error) {
	s := int64(ctrl & 0x1f)
	if s < 29 {
		return s, at, nil
	}
	n := s - 28
	b, err := d.read(at, n)
	if err != nil {
		return 0, 0, err
	}
	var v int64
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	switch s {
	case 29:
		v += 29
	case 30:
		v += 285
	default:
		v += 65821
	}
	return v, at + n, nil
}

func (d decoder) value(kind int, size, at int64, depth int) (any, int64, error) {
	switch kind {
	case typeMap:
		return d.mapOf(size, at, depth)
	case typeArray:
		if size > d.end-at {
			return nil, 0, ErrFormat
		}
		out := make([]any, 0, size)
		for range size {
			v, next, err := d.decode(at, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out, at = append(out, v), next
		}
		return out, at, nil
	case typeBool:
		if size > 1 {
			return nil, 0, ErrFormat
		}
		return size == 1, at, nil
	case typeContainer, typeEnd:
		return nil, at, nil
	}

	b, err := d.read(at, size)
	if err != nil {
		return nil, 0, err
	}
	next := at + size
	switch kind {
	case typeString:
		return string(b), next, nil
	case typeBytes:
		return b, next, nil
	case typeDouble:
		if size != 8 {
			return nil, 0, ErrFormat
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), next, nil
	case typeFloat:
		if size != 4 {
			return nil, 0, ErrFormat
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b))), next, nil
	case typeUint16, typeUint32, typeUint64:
		if size > uintWidth(kind) {
			return nil, 0, ErrFormat
		}
		var v uint64
		for _, c := range b {
			v = v<<8 | uint64(c)
		}
		return v, next, nil
	case typeInt32:
		if size > 4 {
			return nil, 0, ErrFormat
		}
		var v uint32
		for _, c := range b {
			v = v<<8 | uint32(c)
		}
		return int64(int32(v)), next, nil
	case typeUint128:
		if size > 16 {
			return nil, 0, ErrFormat
		}
		return b, next, nil
	}
	return nil, 0, fmt.Errorf("%w: field type %d", ErrFormat, kind)
}

func (d decoder) mapOf(size, at int64, depth int) (any, int64, error) {
	if size > d.end-at {
		return nil, 0, ErrFormat
	}
	out := make(map[string]any, min(size, 64))
	for range size {
		k, next, err := d.decode(at, depth+1)
		if err != nil {
			return nil, 0, err
		}
		key, ok := k.(string)
		if !ok {
			return nil, 0, fmt.Errorf("%w: a map key is not a string", ErrFormat)
		}
		v, after, err := d.decode(next, depth+1)
		if err != nil {
			return nil, 0, err
		}
		out[key], at = v, after
	}
	return out, at, nil
}

// uintWidth is the most bytes an unsigned integer type holds.
func uintWidth(kind int) int64 {
	switch kind {
	case typeUint16:
		return 2
	case typeUint32:
		return 4
	}
	return 8
}

func asUint(v any) uint64 {
	u, _ := v.(uint64)
	return u
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// Path returns the value at a path of map keys and array indexes in a
// record, such as Path(rec, "city", "names", "en") or
// Path(rec, "subdivisions", 0, "names", "en"), or nil.
func Path(record any, path ...any) any {
	v := record
	for _, step := range path {
		switch s := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[s]
		case int:
			a, ok := v.([]any)
			if !ok || s < 0 || s >= len(a) {
				return nil
			}
			v = a[s]
		default:
			return nil
		}
	}
	return v
}
