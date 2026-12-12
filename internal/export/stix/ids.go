// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package stix writes what Amass holds for a subject, and what it found
// about it, as a STIX 2.1 bundle: the form threat intelligence platforms
// import. It knows assets and findings only as the export records, and
// makes no request of its own.
package stix

import (
	"crypto/sha1" // a version 5 UUID is defined over SHA-1 (RFC 4122); nothing is secured by it
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

// observableNamespace is the namespace STIX 2.1 gives for the identifier
// of a cyber-observable object (00abedb4-aa42-466c-9c01-fed23315a9b7):
// every producer that names an address or a domain derives the same
// identifier for it, so a platform that holds the object already keeps
// one.
var observableNamespace = [16]byte{0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33,
	0x15, 0xa9, 0xb7}

// amassNamespace is the namespace of every other identifier Amass derives
// (6a6cab8b-e9d9-50b7-bc94-89ecfb0bf3f4, the version 5 UUID of the URL
// https://github.com/owasp-amass/amass). The standard keeps the
// observables' namespace for observables alone.
var amassNamespace = [16]byte{0x6a, 0x6c, 0xab, 0x8b, 0xe9, 0xd9, 0x50, 0xb7, 0xbc, 0x94, 0x89, 0xec, 0xfb,
	0x0b, 0xf3, 0xf4}

// uuid5 is the version 5 UUID of a name in a namespace (RFC 4122).
func uuid5(namespace [16]byte, name string) string {
	h := sha1.New()
	_, _ = h.Write(namespace[:])
	_, _ = h.Write([]byte(name))
	sum := h.Sum(nil)[:16]
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	x := hex.EncodeToString(sum)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// observableID is the identifier of a cyber-observable object: its type
// and the version 5 UUID of its ID-contributing properties, written as
// canonical JSON (RFC 8785). A property is a string or, for an autonomous
// system's number, an integer.
func observableID(objectType string, properties map[string]any) string {
	return objectType + "--" + uuid5(observableNamespace, canonical(properties))
}

// derivedID is the identifier of an object that is not an observable: its
// type and the version 5 UUID, in Amass's namespace, of what tells it from
// every other object of its type. The same thing exported twice is the
// same object, so a platform updates what it has.
func derivedID(objectType string, parts ...string) string {
	return objectType + "--" + uuid5(amassNamespace, objectType+"\x00"+strings.Join(parts, "\x00"))
}

// canonical writes properties as canonical JSON: keys in order, no space,
// and a string escaped only where JSON requires it.
func canonical(properties map[string]any) string {
	keys := make([]string, 0, len(properties))
	for k := range properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		quote(&b, k)
		b.WriteByte(':')
		switch v := properties[k].(type) {
		case int:
			b.WriteString(strconv.Itoa(v))
		case string:
			quote(&b, v)
		}
	}
	b.WriteByte('}')
	return b.String()
}

// quote writes s as a JSON string the way canonical JSON does: a quote, a
// backslash and the control characters escaped, and every other character
// as it is.
func quote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteString(hex.EncodeToString([]byte{byte(r)}))
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}
