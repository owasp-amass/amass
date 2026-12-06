// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"regexp"
	"strings"
	"unicode"

	fnparser "github.com/caffix/fullname_parser"
)

// PersonName is a person's name split into its parts, and the full name
// written from them.
type PersonName struct {
	Full, First, Middle, Last string
}

// ParsePersonName splits a raw name as a person's, and reports false when
// it does not split into a given name and a family name (a single word, or
// what the parser cannot place). The full name is written title, given,
// middle and family name, then the suffix after a comma. A family name
// written first with no space after its comma ("Doe,Jane", as directories
// export it) is read as "Doe, Jane".
func ParsePersonName(raw string) (PersonName, bool) {
	raw = tightCommaRe.ReplaceAllString(strings.TrimSpace(raw), ", $1")
	if raw == "" || len(strings.Split(raw, " ")) == 1 {
		return PersonName{}, false
	}

	name := fnparser.ParseFullname(raw)
	// a lone initial before a surname reads to the parser as a title (M. for
	// Monsieur in "M. Tulip"), but in a written name it is the first name's
	// initial
	if name.First == "" && name.Last != "" && isInitial(name.Title) {
		name.First, name.Title = name.Title, ""
	}
	if name.First == "" || name.Last == "" {
		return PersonName{}, false
	}

	var full string
	if name.Title != "" {
		full += name.Title + " "
	}
	full += name.First + " "
	if name.Middle != "" {
		full += name.Middle + " "
	}
	full += name.Last
	if name.Suffix != "" {
		full += ", " + name.Suffix
	}

	return PersonName{Full: full, First: name.First, Middle: name.Middle, Last: name.Last}, true
}

// isInitial reports whether s is one letter, with or without a period.
func isInitial(s string) bool {
	r := []rune(strings.TrimSuffix(s, "."))
	return len(r) == 1 && unicode.IsLetter(r[0])
}

// tightCommaRe finds a comma with no space after it.
var tightCommaRe = regexp.MustCompile(`,(\S)`)
