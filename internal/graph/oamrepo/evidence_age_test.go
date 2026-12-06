// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
)

// The adapter weighs the age of evidence as options.evidence_age says: the
// catalog's window, scaled, unless the signal has days of its own.
func TestAdapterStaleAfter(t *testing.T) {
	const day = 24 * time.Hour
	scale, off := 2.0, false
	cfg := config.NewConfig()
	cfg.EvidenceAge = &config.EvidenceAgeSettings{Apply: &off, Scale: &scale, Days: map[string]int{"shared-mx": 10}}
	if a := New(nil, cfg); !a.EvidenceAgeOff || a.EvidenceAgeScale != 2 || a.EvidenceAgeDays["shared-mx"] != 10 {
		t.Errorf("the adapter of a configuration with options.evidence_age = %+v", a)
	}

	for _, tc := range []struct {
		name    string
		adapter Adapter
		signal  string
		catalog int
		want    time.Duration
		ok      bool
	}{
		{"no settings", Adapter{}, "shared-mx", 60, 60 * day, true},
		{"no window in the catalog", Adapter{}, "cert-subject-org", 0, 0, false},
		{"unset", New(nil, config.NewConfig()), "shared-mx", 60, 60 * day, true},
		{"off", Adapter{EvidenceAgeOff: true}, "shared-mx", 60, 0, false},
		{"scaled", Adapter{EvidenceAgeScale: 2}, "shared-mx", 60, 120 * day, true},
		{"its own days", Adapter{EvidenceAgeDays: map[string]int{"shared-mx": 10}}, "shared-mx", 60, 10 * day, true},
		{"its own days, scaled", Adapter{EvidenceAgeScale: 3, EvidenceAgeDays: map[string]int{"shared-mx": 10}},
			"shared-mx", 60, 30 * day, true},
		{"never by its own days", Adapter{EvidenceAgeDays: map[string]int{"shared-mx": 0}}, "shared-mx", 60, 0, false},
		{"days for a signal the catalog gives none", Adapter{EvidenceAgeDays: map[string]int{"cert-subject-org": 30}},
			"cert-subject-org", 0, 30 * day, true},
		{"another signal's days", Adapter{EvidenceAgeDays: map[string]int{"shared-mx": 10}}, "mx-own-domain", 60,
			60 * day, true},
	} {
		if got, ok := tc.adapter.StaleAfter(tc.signal, tc.catalog); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %v, %v; want %v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
