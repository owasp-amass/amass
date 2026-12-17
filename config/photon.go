// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/url"
	"strings"
)

// PhotonURLOption names a Photon geocoding server of the user's own, which
// gives a precise position its street address when Nominatim gives none.
// There is no default: Photon's public demonstration server is not for an
// application's use, so the Photon data source asks nothing unless it is set.
const PhotonURLOption = "photon_url"

// PhotonURL returns options.photon_url without a trailing slash, or "" when
// it is not set or is not an http or https URL with a host.
func (c *Config) PhotonURL() string {
	if c == nil || c.Options == nil {
		return ""
	}

	s, _ := c.Options[PhotonURLOption].(string)
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	u, err := url.Parse(s)
	if s == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return s
}
