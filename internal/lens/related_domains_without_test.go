// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"strings"
	"testing"
)

func domainsOf(r RelatedDomainsReport) []string {
	var out []string
	for _, d := range r.Domains {
		out = append(out, d.Domain)
	}
	return out
}

// The domains a reader names as in scope are left out of the report and
// listed apart; a host names its registered domain. Naming none changes
// nothing.
func TestRelatedDomainsWithout(t *testing.T) {
	report := RelatedDomainsReport{Org: "Acme Corporation", OrgID: "acme", Domains: []HorizontalDomain{
		{Domain: "acme.com", Confidence: 97, Signals: []string{"shared certificate subject organization"}},
		{Domain: "acme.net", Confidence: 75, Signals: []string{"shared certificate subject organization"}},
		{Domain: "acme.org", Confidence: 70, Signals: []string{"shared registrant organization"}},
	}}

	got := report.Without(" WWW.Acme.com. ", "acme.org", "", "example.com")
	if want := []string{"acme.net"}; !slices.Equal(domainsOf(got), want) {
		t.Errorf("domains = %v, want %v", domainsOf(got), want)
	}
	if want := []string{"acme.com", "acme.org"}; !slices.Equal(got.LeftOut, want) {
		t.Errorf("left out = %v, want %v", got.LeftOut, want)
	}
	if len(report.Domains) != 3 || report.LeftOut != nil {
		t.Errorf("the report itself changed: %+v", report)
	}
	text := FormatRelatedDomainsReport(got)
	if !strings.Contains(text, "  acme.net (confidence 75)") || strings.Contains(text, "  acme.com (") ||
		!strings.Contains(text, "Left out, named as in scope: acme.com, acme.org\n") {
		t.Errorf("text = %q", text)
	}

	none := report.Without("", " ")
	if len(none.Domains) != 3 || none.LeftOut != nil ||
		FormatRelatedDomainsReport(none) != FormatRelatedDomainsReport(report) {
		t.Errorf("naming no domain changed the report: %+v", none)
	}

	all := report.Without("acme.com", "acme.net", "acme.org")
	if text := FormatRelatedDomainsReport(all); !strings.Contains(text, "No other related domains found.\n") {
		t.Errorf("text with every domain left out = %q", text)
	}
}
