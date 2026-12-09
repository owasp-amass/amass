// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dbase

import "encoding/binary"

// Build writes a dBASE III table of the fields and records, with the
// record at deleted marked deleted (-1 for none); each value is written as
// Latin-1 bytes, padded with spaces to its field's length. It is for tests
// of the code that reads registries' tables.
func Build(fields []Field, records [][]string, deleted int) []byte {
	recordLen := 1
	for _, f := range fields {
		recordLen += f.Length
	}
	headerLen := headerSize + descriptorSize*len(fields) + 1

	b := make([]byte, headerLen, headerLen+recordLen*len(records)+1)
	b[0] = 0x03
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(records)))
	binary.LittleEndian.PutUint16(b[8:10], uint16(headerLen))
	binary.LittleEndian.PutUint16(b[10:12], uint16(recordLen))
	for i, f := range fields {
		d := b[headerSize+i*descriptorSize:]
		copy(d[:11], f.Name)
		d[11] = f.Type
		d[16] = byte(f.Length)
	}
	b[headerLen-1] = 0x0D

	for i, rec := range records {
		flag := byte(' ')
		if i == deleted {
			flag = '*'
		}
		b = append(b, flag)
		for j, f := range fields {
			v := make([]byte, f.Length)
			for k := range v {
				v[k] = ' '
			}
			var s []byte
			if j < len(rec) {
				for _, r := range rec[j] {
					s = append(s, byte(r))
				}
			}
			copy(v, s)
			b = append(b, v...)
		}
	}
	return append(b, 0x1A)
}
