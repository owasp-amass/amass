// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// subprocessorPage is a subprocessor list as such pages are commonly
// written: a table of the third parties, with their purpose and location,
// beside a table of something else.
const subprocessorPage = `<html><head><title>Sub-processors | Acme</title></head><body>
<table><tr><th>Office</th><th>City</th></tr><tr><td>Head office</td><td>Utica</td></tr></table>
<table>
 <thead><tr><th>Purpose</th><th>Sub-processor Name</th><th>Location</th></tr></thead>
 <tbody>
  <tr><td>Hosting</td><td> Acme   Cloud, Inc. </td><td>United States</td></tr>
  <tr><td>Email</td><td><a href="https://mail.example.org">Example Mail</a><br>Ltd.</td><td>Ireland</td></tr>
  <tr><td>Backups</td><td>acme cloud, inc.</td><td>Germany</td></tr>
  <tr><td>Support</td><td></td><td>Canada</td></tr>
  <tr><td>Analytics</td><td>` + "A name far too long to be any company's name, which is most likely a sentence instead" + `</td></tr>
  <tr><td>Payments</td></tr>
 </tbody>
</table></body></html>`

func TestSubprocessorNames(t *testing.T) {
	c := semantics.SubprocessorCatalog()
	got := subprocessorNames([]byte(subprocessorPage), c)
	if want := []string{"Acme Cloud, Inc.", "Example Mail Ltd."}; !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}

	// a table whose header names no subprocessor column is not read, and a
	// table without a header row takes its first row for one
	for name, body := range map[string]string{
		"no such column":  `<table><tr><th>Purpose</th><th>Location</th></tr><tr><td>Hosting</td><td>Ireland</td></tr></table>`,
		"no table":        `<ul><li>Acme Cloud, Inc.</li></ul>`,
		"not HTML at all": `Acme Cloud, Inc.`,
	} {
		if got := subprocessorNames([]byte(body), c); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	plain := `<table><tr><td>Vendor</td><td>Use</td></tr><tr><td>Acme Cloud</td><td>Hosting</td></tr></table>`
	if got := subprocessorNames([]byte(plain), c); !slices.Equal(got, []string{"Acme Cloud"}) {
		t.Errorf("a table without header cells: %q", got)
	}

	// a column naming subprocessors is preferred to one that merely says name
	both := `<table><tr><th>Name of service</th><th>Subprocessor</th></tr>` +
		`<tr><td>Hosting</td><td>Acme Cloud</td></tr></table>`
	if got := subprocessorNames([]byte(both), c); !slices.Equal(got, []string{"Acme Cloud"}) {
		t.Errorf("preferred column: %q", got)
	}

	// a table within a cell is its own table
	nested := `<table><tr><th>Vendor</th></tr><tr><td>Acme Cloud<table><tr><th>Region</th></tr>` +
		`<tr><td>EU</td></tr></table></td></tr></table>`
	if got := subprocessorNames([]byte(nested), c); !slices.Equal(got, []string{"Acme Cloud"}) {
		t.Errorf("nested table: %q", got)
	}

	// no more than max_names are taken
	var b strings.Builder
	b.WriteString("<table><tr><th>Vendor</th></tr>")
	for i := range c.MaxNames + 10 {
		b.WriteString("<tr><td>Vendor " + strings.Repeat("x", i%7) + string(rune('A'+i%26)) + string(rune('a'+i/26)) +
			"</td></tr>")
	}
	if got := subprocessorNames([]byte(b.String()+"</table>"), c); len(got) != c.MaxNames {
		t.Errorf("%d names taken, want %d", len(got), c.MaxNames)
	}
}

func TestIsSubprocessorPage(t *testing.T) {
	c := semantics.SubprocessorCatalog()
	for _, p := range []struct {
		title, path string
		want        bool
	}{
		{"Sub-processors | Acme", "/legal", true},
		{"Legal", "/legal/subprocessors", true},
		{"Trust Center", "/sub_processors/", true},
		{"SUBPROCESSOR LIST", "/", true},
		{"Privacy Policy", "/privacy", false},
		{"Processors", "/processors", false},
	} {
		if got := c.IsSubprocessorPage(p.title, p.path); got != p.want {
			t.Errorf("%q %q = %v, want %v", p.title, p.path, got, p.want)
		}
	}
}
