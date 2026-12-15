// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"strings"
	"unicode"

	"github.com/owasp-amass/open-asset-model/contact"
)

// unitWords begin the unit of an address written on one line.
var unitWords = map[string]bool{
	"suite": true, "ste": true, "unit": true, "apt": true, "apartment": true,
	"fl": true, "floor": true, "rm": true, "room": true, "flat": true, "#": true,
}

// ParseStreetLine reads the house number, street and unit of the street
// line a register or map lists for an address: with libpostal when it is
// running, and otherwise from the line itself (SplitStreetLine). The
// locality, region and postcode help libpostal; any may be empty.
func ParseStreetLine(line, locality, region, postcode, country string) *contact.StreetAddress {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}

	full := line
	for _, s := range []string{locality, strings.TrimSpace(region + " " + postcode)} {
		if s = strings.TrimSpace(s); s != "" {
			full += ", " + s
		}
	}
	if parsed := ParseStreetAddressIn(full, country); parsed != nil && parsed.StreetName != "" {
		return parsed
	}
	return SplitStreetLine(line)
}

// SplitStreetLine reads "123 Main St, Suite 4" as the number 123, the street
// "Main St" and the unit "Suite 4". A unit written first ("Flat 2, 10 High
// Street") is read too. A line with no house number names no building, and
// nil is returned.
func SplitStreetLine(line string) *contact.StreetAddress {
	var words []string
	for _, seg := range strings.Split(line, ",") {
		words = append(words, strings.Fields(seg)...)
	}

	// a unit written ahead of the number: "Flat 2 10 High Street"
	var lead []string
	if len(words) > 2 && unitWords[unitWord(words[0])] && strings.ContainsFunc(words[1], unicode.IsDigit) &&
		strings.ContainsFunc(words[2], unicode.IsDigit) {
		lead, words = words[:2], words[2:]
	}
	if len(words) < 2 || !strings.ContainsFunc(words[0], unicode.IsDigit) {
		return nil
	}

	end := len(words)
	for i := 1; i < len(words); i++ {
		w := unitWord(words[i])
		if unitWords[w] || (strings.HasPrefix(w, "#") && i > 1) {
			end = i
			break
		}
	}
	if end == 1 {
		return nil
	}

	unit := strings.Join(append(lead, words[end:]...), " ")
	return &contact.StreetAddress{
		BuildingNumber: words[0],
		StreetName:     strings.Join(words[1:end], " "),
		Unit:           unit,
	}
}

func unitWord(w string) string {
	return strings.ToLower(strings.TrimRight(w, ".:"))
}

// SameStreetLine reports whether an address a source lists (its house
// number, street and unit) is the stored address: the same house number and
// street, and the same unit. A stored address without a unit matches only a
// listing without one, so a building's tenants are not each taken for the
// building. country is the stored address's alpha-2 code.
func SameStreetLine(stored, listed *contact.StreetAddress, country string) bool {
	if stored == nil || listed == nil {
		return false
	}
	return SameBuildingNumber(listed.BuildingNumber, stored.BuildingNumber) &&
		SameStreet(listed.StreetName, stored.StreetName, country) &&
		SameUnit(listed.Unit, stored.Unit, country)
}
