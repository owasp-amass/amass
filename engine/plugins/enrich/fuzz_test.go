// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"testing"
)

// A response's headers are what a web server sent. Whatever they hold, no
// more is taken from them than the bound, and every reporting endpoint
// taken is a web address with a host. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseHeaderRefs(f *testing.F) {
	f.Add("default-src 'self' https://cdn.example.com *.example.net; report-uri /csp https://reports.example.com/csp",
		"https://app.example.com", `{"group":"default","endpoints":[{"url":"https://reports.example.com/a"}]}`,
		`default="https://reports.example.com/b"`)
	f.Add("script-src;;; img-src data: blob: 'unsafe-inline' http://[::1]/ ftp://files.example.com", "*", "{", "=")
	f.Add("report-uri javascript:alert(1) //reports.example.com/x http://", "null", "[]", `a="", b="https://"`)
	f.Add("", "", "", "")

	f.Fuzz(func(t *testing.T, csp, origin, reportTo, endpoints string) {
		refs := parseHeaderRefs(map[string][]string{
			"Content-Security-Policy":             {csp},
			"Content-Security-Policy-Report-Only": {csp, origin},
			"Access-Control-Allow-Origin":         {origin},
			"Report-To":                           {reportTo},
			"Reporting-Endpoints":                 {endpoints},
			"X-Powered-By":                        {origin},
			"Server":                              {endpoints},
		})
		for name, n := range map[string]int{"content sources": len(refs.contentSources),
			"allowed origins": len(refs.allowedOrigins), "reporting endpoints": len(refs.reportEndpoints)} {
			if n > maxHeaderRefs {
				t.Fatalf("%d %s, past the bound of %d", n, name, maxHeaderRefs)
			}
		}
		for _, u := range refs.reportEndpoints {
			if u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				t.Fatalf("the reporting endpoint %+v is no web address", u)
			}
		}
	})
}
