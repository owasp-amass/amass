// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// EvidenceAgeOption is the options object for how the age of stored
// evidence is weighed. A relationship that was not seen again when the
// asset it belongs to was is stale: a strong signal that rests on it counts
// as supporting. The signal catalog gives each signal the days it allows
// between the two (stale_after_days). options.evidence_age.apply set to
// false keeps evidence from ever going stale, options.evidence_age.scale
// multiplies every window, and options.evidence_age.days sets the window of
// a signal by its ID, where 0 keeps that signal's evidence from going
// stale.
const EvidenceAgeOption = "evidence_age"

// The most options.evidence_age accepts: a scale of 100, and a window of a
// hundred years.
const (
	MaxEvidenceAgeScale = 100.0
	MaxEvidenceAgeDays  = 36500
)

// EvidenceAgeSettings is options.evidence_age. A setting that is not set is
// nil.
type EvidenceAgeSettings struct {
	Apply *bool          `json:"apply,omitempty"`
	Scale *float64       `json:"scale,omitempty"`
	Days  map[string]int `json:"days,omitempty"`
}

// loadEvidenceAgeSettings reads options.evidence_age: an object with apply,
// true or false; scale, a number above 0 and at most MaxEvidenceAgeScale;
// and days, an object of signal IDs with a whole number of days from 0 to
// MaxEvidenceAgeDays each.
func (c *Config) loadEvidenceAgeSettings(cfg *Config) error {
	raw, ok := c.Options[EvidenceAgeOption]
	if !ok {
		return nil
	}
	obj, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must be an object, such as {apply: true, scale: 2, days: {shared-mx: 30}}",
			EvidenceAgeOption)
	}

	var set EvidenceAgeSettings
	for k, v := range obj {
		switch k {
		case "apply":
			b, ok := v.(bool)
			if !ok {
				return fmt.Errorf("%s.apply must be true or false", EvidenceAgeOption)
			}
			set.Apply = &b
		case "scale":
			f, ok := positiveNumber(v)
			if !ok || f > MaxEvidenceAgeScale {
				return fmt.Errorf("%s.scale must be a number above 0 and at most %g", EvidenceAgeOption,
					MaxEvidenceAgeScale)
			}
			set.Scale = &f
		case "days":
			days, ok := v.(map[string]interface{})
			if !ok {
				return fmt.Errorf("%s.days must be an object of signal IDs, such as {shared-mx: 30}", EvidenceAgeOption)
			}
			set.Days = make(map[string]int, len(days))
			for id, d := range days {
				n, ok := wholeNumber(d)
				switch {
				case !semantics.IsSignalID(id):
					return fmt.Errorf("%s.days: the signal catalog has no signal %q (amass review signals lists them)",
						EvidenceAgeOption, id)
				case !ok || n < 0 || n > MaxEvidenceAgeDays:
					return fmt.Errorf("%s.days.%s must be a whole number of days from 0 to %d", EvidenceAgeOption, id,
						MaxEvidenceAgeDays)
				}
				set.Days[id] = n
			}
		default:
			return fmt.Errorf("%s accepts only apply, scale and days", EvidenceAgeOption)
		}
	}

	c.EvidenceAge = &set
	return nil
}

// positiveNumber reads a number above 0 from a decoded option value.
func positiveNumber(v interface{}) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case float64:
		f = n
	default:
		return 0, false
	}
	return f, f > 0
}

// EvidenceAging returns how the age of evidence is weighed:
// options.evidence_age, or what holds without it. With apply false no
// evidence goes stale. A signal's window is its days in days when it has
// them, else the signal catalog's, multiplied by scale.
func (c *Config) EvidenceAging() (apply bool, scale float64, days map[string]int) {
	apply, scale = true, 1
	if c == nil || c.EvidenceAge == nil {
		return apply, scale, nil
	}
	if c.EvidenceAge.Apply != nil {
		apply = *c.EvidenceAge.Apply
	}
	if c.EvidenceAge.Scale != nil {
		scale = *c.EvidenceAge.Scale
	}
	return apply, scale, c.EvidenceAge.Days
}
