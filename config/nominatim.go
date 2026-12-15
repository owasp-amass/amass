// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/url"
	"strings"
)

// NominatimURLOption names the Nominatim server the geocoding of street
// addresses outside the United States asks: OpenStreetMap's own by default,
// or one of the user's.
const NominatimURLOption = "nominatim_url"

// DefaultNominatimURL is OpenStreetMap's own Nominatim server, whose usage
// policy allows an application at most one request a second.
const DefaultNominatimURL = "https://nominatim.openstreetmap.org"

// NominatimURL returns options.nominatim_url without a trailing slash, or
// DefaultNominatimURL when it is not set or is not an http or https URL with
// a host.
func (c *Config) NominatimURL() string {
	if c == nil || c.Options == nil {
		return DefaultNominatimURL
	}

	s, _ := c.Options[NominatimURLOption].(string)
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	u, err := url.Parse(s)
	if s == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return DefaultNominatimURL
	}
	return s
}
