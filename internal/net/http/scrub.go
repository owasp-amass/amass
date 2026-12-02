// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Some data sources take their key in the request's URL, and a URL finds its
// way into text: Go's error for a failed request quotes it whole, and a
// message may name the page that was asked for. Scrub takes the credentials
// out of such text before it is logged or returned.

// secretParams matches a query parameter that carries a credential, and
// userinfo matches the password in a URL's user information.
var (
	secretParams = regexp.MustCompile(`(?i)([?&](?:api[_-]?key|key|token|access[_-]?token|secret|` +
		`client[_-]?secret|password|passwd|auth|signature|sig)=)[^&#\s"'<>]+`)
	userinfo = regexp.MustCompile(`(://[^/\s:@"'<>]*:)[^@/\s"'<>]+@`)
)

// scrubbed replaces a credential.
const scrubbed = "REDACTED"

// Scrub returns s with the credentials of any URL in it replaced: the value
// of a query parameter that carries one (api_key, apikey, key, token and the
// like) and the password of a URL's user information. The rest of the text,
// other parameters included, is kept.
func Scrub(s string) string {
	if strings.Contains(s, "=") {
		s = secretParams.ReplaceAllString(s, "${1}"+scrubbed)
	}
	if strings.Contains(s, "@") {
		s = userinfo.ReplaceAllString(s, "${1}"+scrubbed+"@")
	}
	return s
}

// scrubError takes the credentials out of the URL a failed request's error
// quotes.
func scrubError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		uerr.URL = Scrub(uerr.URL)
	}
	return err
}
