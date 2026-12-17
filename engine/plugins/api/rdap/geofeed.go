// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"net/url"
	"strings"

	"github.com/openrdap/rdap"
)

// geofeedURL returns the geofeed (RFC 8805) a registry's answer names for an
// IP network: a link with the relation "geofeed" (RFC 9877), or a remark
// that reads "Geofeed <URL>" or is titled geofeed (RFC 9632). The URL is
// text of the answer, so only an HTTPS one with a host and no credentials
// is taken; "" when there is none.
func geofeedURL(resp *rdap.IPNetwork) string {
	if resp == nil {
		return ""
	}
	for _, l := range resp.Links {
		if strings.EqualFold(strings.TrimSpace(l.Rel), "geofeed") {
			if u := feedURL(l.Href); u != "" {
				return u
			}
		}
	}
	for _, r := range resp.Remarks {
		titled := strings.EqualFold(strings.TrimSpace(r.Title), "geofeed")
		for _, line := range r.Description {
			f := strings.Fields(line)
			switch {
			case len(f) == 2 && strings.EqualFold(f[0], "geofeed"):
				if u := feedURL(f[1]); u != "" {
					return u
				}
			case titled && len(f) == 1:
				if u := feedURL(f[0]); u != "" {
					return u
				}
			}
		}
	}
	return ""
}

func feedURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return ""
	}
	return u.String()
}
