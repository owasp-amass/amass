// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package schemaorg

import (
	"testing"
	"unicode/utf8"
)

// The page read here is the home page of a domain, whose publisher wrote
// it: whatever its JSON-LD holds, an organization is taken from it only
// with a name, and what is taken is text. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseSchemaOrg(f *testing.F) {
	f.Add([]byte(`<html><script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization",` +
		`"name":"OWASP","legalName":"OWASP Foundation, Inc.","url":"https://owasp.org","leiCode":"5493001KJTIIGC8Y1R12",` +
		`"address":{"@type":"PostalAddress","addressCountry":"US"}}</script></html>`))
	f.Add([]byte(`<script type='application/ld+json'>{"@graph":[{"@type":["WebSite"],"name":"site"},` +
		`{"@type":["Corporation","Thing"],"name":"Example Corp","address":{"addressCountry":{"name":"Germany"}}}]}</script>`))
	f.Add([]byte(`<script type="application/ld+json">[{"@type":"Person","name":"Jane Doe","worksFor":{"@type":"Organization",` +
		`"name":{"@value":"Example"}}}]</script>`))
	f.Add([]byte(`<script type="application/ld+json">{"@type":"Organization","name":7,"legalName":null,"address":[[]]}</script>`))
	f.Add([]byte(`<script type="application/ld+json">{"@type":"Organization","name":"unclosed`))
	f.Add([]byte(`<script type="application/ld+json">` + "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[" + `</script>`))
	f.Add([]byte("no page"))

	f.Fuzz(func(t *testing.T, page []byte) {
		c, ok := parseSchemaOrg(page)
		if ok && c.Name == "" && c.LegalName == "" {
			t.Fatalf("an organization without a name was taken: %+v", c)
		}
		if !utf8.Valid(page) {
			return
		}
		for _, s := range []string{c.Name, c.LegalName, c.Country, c.LEI, c.Website} {
			if !utf8.ValidString(s) {
				t.Fatalf("a field is not text: %q", s)
			}
		}
	})
}
