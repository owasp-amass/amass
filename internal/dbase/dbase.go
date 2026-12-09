// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package dbase reads the records of a dBASE III or IV table (a .dbf
// file), as some registries still publish their data. Only character and
// numeric fields are read as text; memo fields, which point into a separate
// .dbt file, are read as the pointer they hold.
package dbase

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// headerSize and descriptorSize are the sizes of a table's header and of
// each field descriptor after it.
const (
	headerSize     = 32
	descriptorSize = 32
)

// Field is one column of a table.
type Field struct {
	Name   string
	Type   byte
	Length int
	offset int
}

// Table is a parsed table: its fields and, for each record that is not
// marked deleted, its values as text, in field order, with trailing spaces
// removed. Text is decoded as Latin-1 (ISO 8859-1), which is what such
// tables carry; accented letters come out right.
type Table struct {
	Fields  []Field
	Records [][]string
}

// Read parses a dBASE table.
func Read(b []byte) (*Table, error) {
	if len(b) < headerSize+1 {
		return nil, errors.New("dbase: too short for a header")
	}
	count := int(binary.LittleEndian.Uint32(b[4:8]))
	headerLen := int(binary.LittleEndian.Uint16(b[8:10]))
	recordLen := int(binary.LittleEndian.Uint16(b[10:12]))
	if headerLen > len(b) || recordLen < 1 {
		return nil, errors.New("dbase: the header's lengths do not fit the file")
	}

	t := &Table{}
	offset := 1 // the deletion flag comes first
	for o := headerSize; o+descriptorSize <= headerLen && b[o] != 0x0D; o += descriptorSize {
		d := b[o : o+descriptorSize]
		name, _, _ := strings.Cut(string(d[:11]), "\x00")
		f := Field{Name: strings.TrimSpace(name), Type: d[11], Length: int(d[16]), offset: offset}
		offset += f.Length
		t.Fields = append(t.Fields, f)
	}
	if offset > recordLen {
		return nil, fmt.Errorf("dbase: the fields need %d bytes, a record has %d", offset, recordLen)
	}

	for i := 0; i < count; i++ {
		start := headerLen + i*recordLen
		if start+recordLen > len(b) {
			break
		}
		rec := b[start : start+recordLen]
		if rec[0] == '*' {
			continue
		}
		values := make([]string, len(t.Fields))
		for j, f := range t.Fields {
			values[j] = strings.TrimRight(latin1(rec[f.offset:f.offset+f.Length]), " \x00")
		}
		t.Records = append(t.Records, values)
	}
	return t, nil
}

// Column returns the position of the named field, case aside, or -1.
func (t *Table) Column(name string) int {
	for i, f := range t.Fields {
		if strings.EqualFold(f.Name, name) {
			return i
		}
	}
	return -1
}

// latin1 decodes Latin-1 text: each byte is the code point of its value.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}
