// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"strings"
	"unicode"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/open-asset-model/contact"
)

// unitWords begin the unit of an address written on one line.
var unitWords = map[string]bool{
	"suite": true, "ste": true, "unit": true, "apt": true, "apartment": true,
	"fl": true, "floor": true, "rm": true, "room": true, "#": true,
}

// atAddress reports whether one of the place's addresses is the stored
// address: the same country, house number and street, and the same unit.
// A stored address without a unit matches only a place without one, so a
// building's tenants are not each taken for the building. Nearness alone
// never matches: the place must be listed at the address.
func atAddress(loc *contact.StreetAddress, pl *place) bool {
	country := strings.ToUpper(support.CountryToAlpha2Code(strings.TrimSpace(loc.Country)))
	for _, pa := range pl.Addresses {
		pc := strings.ToUpper(support.CountryToAlpha2Code(strings.TrimSpace(pa.Country)))
		if country != "" && pc != "" && pc != country {
			continue
		}
		if pc == "" {
			pc = country
		}

		got := parseFreeform(pa, pc)
		if got == nil || !support.SameBuildingNumber(got.BuildingNumber, loc.BuildingNumber) {
			continue
		}
		if !support.SameStreet(got.StreetName, loc.StreetName, country) {
			continue
		}
		if support.SameUnit(got.Unit, loc.Unit, country) {
			return true
		}
	}
	return false
}

// parseFreeform reads the house number, street and unit of a place's
// address: with libpostal when it is running, and otherwise from the line
// itself (the house number first, then the street, then any unit).
func parseFreeform(pa placeAddress, country string) *contact.StreetAddress {
	line := strings.TrimSpace(pa.Freeform)
	if line == "" {
		return nil
	}

	full := line
	for _, s := range []string{pa.Locality, strings.TrimSpace(pa.Region + " " + pa.Postcode)} {
		if s = strings.TrimSpace(s); s != "" {
			full += ", " + s
		}
	}
	if parsed := support.ParseStreetAddressIn(full, country); parsed != nil && parsed.StreetName != "" {
		return parsed
	}
	return splitLine(line)
}

// splitLine reads "123 Main St, Suite 4" as the number 123, the street
// "Main St" and the unit "Suite 4". A line that does not begin with a
// number names no house number, and is not matched.
func splitLine(line string) *contact.StreetAddress {
	var words []string
	for _, seg := range strings.Split(line, ",") {
		words = append(words, strings.Fields(seg)...)
	}
	if len(words) < 2 || !strings.ContainsFunc(words[0], unicode.IsDigit) {
		return nil
	}

	end := len(words)
	for i := 1; i < len(words); i++ {
		w := strings.ToLower(strings.TrimRight(words[i], "."))
		if unitWords[w] || (strings.HasPrefix(w, "#") && i > 1) {
			end = i
			break
		}
	}
	if end == 1 {
		return nil
	}
	return &contact.StreetAddress{
		BuildingNumber: words[0],
		StreetName:     strings.Join(words[1:end], " "),
		Unit:           strings.Join(words[end:], " "),
	}
}
