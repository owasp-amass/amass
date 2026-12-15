// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/open-asset-model/contact"
)

// atAddress reports whether one of the place's addresses is the stored
// address: the same country, house number and street, and the same unit
// (support.SameStreetLine). Nearness alone never matches: the place must be
// listed at the address.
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

		listed := support.ParseStreetLine(pa.Freeform, pa.Locality, pa.Region, pa.Postcode, pc)
		if support.SameStreetLine(loc, listed, country) {
			return true
		}
	}
	return false
}
