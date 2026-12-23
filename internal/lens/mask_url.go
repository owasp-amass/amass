// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"net/url"
	"strings"
)

// maskURL hides a password written into a URL.
func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if at := strings.LastIndex(raw, "@"); at >= 0 {
			if scheme := strings.Index(raw, "://"); scheme >= 0 && scheme < at {
				return raw[:scheme+3] + "xxxxx" + raw[at:]
			}
		}

		return raw
	}

	return u.Redacted()
}

// maskQuery is maskURL that also hides the value of each query parameter
// and the fragment, and keeps the parameters' names. A redirect's target
// carries what the service hands on to the next site (a sign-in request, a
// state token): the names say what kind of handover it is, and the values
// are of no use in a report and are not ours to repeat.
func maskQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i+1] + "xxxxx"
		}
		return maskURL(raw)
	}

	if u.RawQuery != "" {
		params := strings.Split(u.RawQuery, "&")
		for i, p := range params {
			name, value, named := strings.Cut(p, "=")
			switch {
			case named && value != "":
				params[i] = name + "=xxxxx"
			case !named && len(p) > maxBareParameter:
				params[i] = "xxxxx"
			}
		}
		u.RawQuery = strings.Join(params, "&")
	}
	if u.Fragment != "" {
		u.Fragment, u.RawFragment = "xxxxx", ""
	}
	return u.Redacted()
}

// maxBareParameter is the longest query parameter without a value that
// maskQuery shows: a longer one is a token written without a name.
const maxBareParameter = 24
