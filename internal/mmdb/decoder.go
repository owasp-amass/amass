// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mmdb

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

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
