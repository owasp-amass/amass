// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func domainKinds(t *testing.T, g graphtest.VendorGraph) (DomainsReport, map[string]bool) {
	t.Helper()

	r, err := FindDomains(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range r.Findings {
		if f.Domain == "owasp.org" {
			got[f.Kind] = true
		}
	}
	return r, got
}

// What DNS answered for the delegation overrides the registration record,
// and a signed domain whose DS records all use a weak algorithm or digest is
// reported, until one of its records uses a sound one.
func TestFindDomainsDNSSEC(t *testing.T) {
	defer func(f func() time.Time) { domainsNow = f }(domainsNow)
	domainsNow = func() time.Time { return time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC) }

	g := postureFixture()
	base := g.EvidenceByID["owasp.org"]
	g.EvidenceByID["owasp.org"] = append(append([]graph.Evidence(nil), base...),
		graphtest.DNSRecord(graph.RRTypeDS, "2371 5 1 0123456789ABCDEF0123456789ABCDEF01234567"),
		graphtest.SimpleProp(dnssecDelegationProp, dnssecSigned))

	r, got := domainKinds(t, g)
	if got[DomainNoDNSSEC] || !got[DomainDNSSECWeak] || !got[DomainDSSHA1] {
		t.Errorf("findings = %+v", r.Findings)
	}
	if !strings.Contains(r.Text(), "DNSSEC signed") || !strings.Contains(r.Text(), "Weak DS digest") {
		t.Errorf("report:\n%s", r.Text())
	}

	// a rolled-over key: one sound DS record clears both findings
	g.EvidenceByID["owasp.org"] = append(g.EvidenceByID["owasp.org"],
		graphtest.DNSRecord(graph.RRTypeDS, "40112 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"))
	if r, got = domainKinds(t, g); got[DomainDNSSECWeak] || got[DomainDSSHA1] {
		t.Errorf("findings after the rollover = %+v", r.Findings)
	}

	// the most recent answer wins: the zone is now unsigned
	older := graphtest.SimpleProp(dnssecDelegationProp, dnssecSigned)
	older.LastSeen = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := graphtest.SimpleProp(dnssecDelegationProp, "unsigned")
	newer.LastSeen = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	g.EvidenceByID["owasp.org"] = append(append([]graph.Evidence(nil), base...), newer, older)
	if r, got = domainKinds(t, g); !got[DomainNoDNSSEC] {
		t.Errorf("findings when unsigned = %+v", r.Findings)
	}
}
