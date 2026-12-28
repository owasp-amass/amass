// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package voices

import "testing"

func v(signal, by string, strong bool) Voice { return Voice{Signal: signal, By: by, Strong: strong} }

func TestDecide(t *testing.T) {
	for _, tc := range []struct {
		name     string
		voices   []Voice
		negative bool
		how      string
		reason   string
	}{
		{"an authority's strong voice is enough", []Voice{v("cert", Authority, true)}, false, Alone,
			"cert is asserted by an authority"},
		{"so is one both sides confirm", []Voice{v("ns", Candidate, true), v("host", Mutual, true)}, false, Alone,
			"host is asserted by both sides"},
		{"an authority's supporting voice is not", []Voice{v("seller", Authority, false)}, false, Review,
			"no strong signal"},
		{"the candidate's word alone waits", []Voice{v("ns", Candidate, true), v("mx", Candidate, true),
			v("favicon", Candidate, false)}, false, Review, "only the candidate says so"},
		{"the organization's word alone waits", []Voice{v("sign-in", Subject, true)}, false, Review,
			"only the organization says so"},
		{"a public source's word alone waits", []Voice{v("website", Public, true)}, false, Review,
			"only a public source says so"},
		{"the other side seconds it", []Voice{v("ns", Candidate, true), v("ptr", Subject, false)}, false, Together,
			"ns (the candidate) with ptr (the organization)"},
		{"a public source does not second the candidate", []Voice{v("registrant", Candidate, true),
			v("website", Public, true)}, false, Review,
			"only the candidate and a public source, which anyone can write to, say so"},
		{"nor the candidate a public source", []Voice{v("favicon", Candidate, false), v("website", Public, true)},
			false, Review, "only the candidate and a public source, which anyone can write to, say so"},
		{"a public source seconds the organization", []Voice{v("sign-in", Subject, true), v("profile", Public, false)},
			false, Together, "sign-in (the organization) with profile (a public source)"},
		{"the organization seconds a public source", []Voice{v("website", Public, true), v("ptr", Subject, false)},
			false, Together, "website (a public source) with ptr (the organization)"},
		{"the organization seconds the candidate beside a public source", []Voice{v("ns", Candidate, true),
			v("website", Public, true), v("ptr", Subject, false)}, false, Together,
			"ns (the candidate) with ptr (the organization)"},
		{"an authority's supporting voice seconds", []Voice{v("ns", Candidate, true), v("seller", Authority, false)},
			false, Together, "ns (the candidate) with seller (an authority)"},
		{"supporting voices from two parties wait", []Voice{v("favicon", Candidate, false), v("ptr", Subject, false)},
			false, Review, "no strong signal"},
		{"a voice that names no party is passed over", []Voice{v("ns", Candidate, true), v("rule", "", true)}, false,
			Review, "only the candidate says so"},
		{"a signal against it always waits", []Voice{v("cert", Authority, true)}, true, Review,
			"a signal counts against it"},
		{"nothing waits", nil, false, Review, "no strong signal"},
	} {
		got := Decide(tc.voices, tc.negative)
		if got.How != tc.how || got.Reason != tc.reason || got.Admits != (tc.how != Review) {
			t.Errorf("%s: %+v, want %s (%s)", tc.name, got, tc.how, tc.reason)
		}
	}
}

func TestOneParty(t *testing.T) {
	for _, tc := range []struct {
		name   string
		voices []Voice
		want   bool
	}{
		{"the candidate alone", []Voice{v("ns", Candidate, true), v("favicon", Candidate, false)}, true},
		{"the organization alone", []Voice{v("origin", Subject, false)}, true},
		{"a public source alone", []Voice{v("website", Public, true)}, true},
		{"nobody", nil, true},
		{"a voice with no party is nobody", []Voice{v("rule", "", true)}, true},
		{"both sides", []Voice{v("ns", Candidate, true), v("ptr", Subject, false)}, false},
		{"the candidate and a public source", []Voice{v("favicon", Candidate, false), v("website", Public, true)}, true},
		{"the organization and a public source", []Voice{v("origin", Subject, false), v("website", Public, true)}, false},
		{"all three", []Voice{v("favicon", Candidate, false), v("website", Public, true), v("origin", Subject, false)},
			false},
		{"an authority", []Voice{v("seller", Authority, false)}, false},
		{"confirmed by both", []Voice{v("host", Mutual, true)}, false},
	} {
		if got := OneParty(tc.voices); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
