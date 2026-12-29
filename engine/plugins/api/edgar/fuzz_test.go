// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package edgar

import (
	"strings"
	"testing"
)

// The exhibit read here is a document a company filed, as a table or as
// lines of text: whatever it holds, every subsidiary read from it has a
// name, on one line. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseSubsidiaries(f *testing.F) {
	f.Add("<html><body><table><tr><th>Name</th><th>Jurisdiction</th></tr>" +
		"<tr><td>Example Holdings LLC</td><td>Delaware</td></tr><tr><td>Example GmbH</td><td>Germany</td><td>100%</td></tr>" +
		"</table></body></html>")
	f.Add("SUBSIDIARIES OF THE REGISTRANT\n\nExample Holdings LLC (Delaware)\nExample Ltd., United Kingdom\n" +
		"Example Pty Ltd - Australia\nExample K.K.        Japan\n")
	f.Add("<table><tr><td></td></tr><tr><td colspan=3>Example &amp; Sons<br>Inc.</td><td>\u00a0</td></tr></table>")
	f.Add("<table><tr><td><table><tr><td>Nested Co</td><td>Ohio</td></tr></table></td></tr>")
	f.Add("( ) , - \n\t\n(((\n")
	f.Add("<")
	f.Add("")

	f.Fuzz(func(t *testing.T, doc string) {
		for _, s := range parseSubsidiaries(doc) {
			if strings.TrimSpace(s.name) == "" {
				t.Fatalf("a subsidiary without a name: %+v", s)
			}
			if strings.ContainsAny(s.name, "\r\n") || strings.ContainsAny(s.jurisdiction, "\r\n") {
				t.Fatalf("a subsidiary across lines: %+v", s)
			}
		}
	})
}
