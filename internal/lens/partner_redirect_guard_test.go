// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"maps"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A domain that only the organization's redirect ties to it, named for
// someone else, is held back as more likely a partner's site; one named for
// the organization, or with other evidence, is not.
func TestThePartnerRedirectGuard(t *testing.T) {
	candidates := map[string]*HorizontalDomain{
		"examplepartner.org": {Domain: "examplepartner.org", SignalIDs: []string{SigRedirectsOut}},
		"acmealumni.org":     {Domain: "acmealumni.org", SignalIDs: []string{SigRedirectsOut}},
		"exampleprogram.org": {Domain: "exampleprogram.org", SignalIDs: []string{SigRedirectsOut, SigNameServerOwn}},
		"exampleshop.com":    {Domain: "exampleshop.com", SignalIDs: []string{SigNameServerOwn}},
		"exampleacme.com":    {Domain: "exampleacme.com", SignalIDs: []string{SigRedirectsOut}},
	}
	got := map[string]string{}
	partnerRedirectGuard(candidates, []string{"Acme University"}, []string{"acme.edu"},
		func(apex, id, signal string, _ ...graph.WitnessEdge) {
			if id != SigPartnerRedirect {
				t.Errorf("%s got %s", apex, id)
			}
			got[apex] = signal
		})
	if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, []string{"examplepartner.org"}) {
		t.Errorf("held back %v, want only examplepartner.org", keys)
	}

	// named for the organization by an alias, or the label of an own domain
	if !namedForOrganization("examplecollege.org", []string{"Acme University", "Example College"}, nil) {
		t.Error("an alias names the domain")
	}
	if !namedForOrganization("acme.org", nil, []string{"acme.edu"}) {
		t.Error("the own domain's label names the domain")
	}
	if namedForOrganization("examplepartner.org", []string{"University"}, nil) {
		t.Error("a generic word names no one")
	}

	neg, ok := LookupHorizontalSignal(SigPartnerRedirect)
	if !ok || neg.Strength != StrengthNegative {
		t.Fatalf("the signal is %+v", neg)
	}
	if c, strong := HorizontalScore([]string{SigRedirectsOut, SigPartnerRedirect}, nil); strong ||
		c >= HorizontalConfidence(SigRedirectsOut) {
		t.Errorf("with the signal against it: %d %v", c, strong)
	}
	if HorizontalAdmission([]string{SigRedirectsOut, SigPartnerRedirect}, nil).Admits {
		t.Error("a candidate with the signal against it was admitted")
	}
}
