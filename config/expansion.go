// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "fmt"

// ExpansionOption is the options object that bounds what one run's scope
// expansion does by itself: options.expansion.admissions is how many domains,
// netblocks and autonomous systems it admits with no person's approval (by
// the admission rule or a model), and options.expansion.model_decisions how
// many candidates it asks the main model about. Past either, a candidate
// waits for a person, so no run can grow on its own without end. What a
// person approved is admitted whatever the count. A limit that is not set
// imposes none.
const ExpansionOption = "expansion"

// The most options.expansion accepts for each limit, and Unlimited, what
// ExpansionLimits returns for a limit that is not set.
const (
	MaxExpansionAdmissions     = 10000
	MaxExpansionModelDecisions = 10000
	Unlimited                  = -1
)

// ExpansionSettings is options.expansion. A limit that is not set is nil.
type ExpansionSettings struct {
	Admissions     *int `json:"admissions,omitempty"`
	ModelDecisions *int `json:"model_decisions,omitempty"`
}

// loadExpansionSettings reads options.expansion: an object with admissions,
// a whole number from 0 to MaxExpansionAdmissions, and model_decisions, one
// from 0 to MaxExpansionModelDecisions.
func (c *Config) loadExpansionSettings(cfg *Config) error {
	raw, ok := c.Options[ExpansionOption]
	if !ok {
		return nil
	}
	obj, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must be an object, such as {admissions: 25, model_decisions: 50}", ExpansionOption)
	}

	var set ExpansionSettings
	for k, v := range obj {
		n, ok := v.(int)
		switch {
		case k == "admissions" && ok && n >= 0 && n <= MaxExpansionAdmissions:
			set.Admissions = &n
		case k == "model_decisions" && ok && n >= 0 && n <= MaxExpansionModelDecisions:
			set.ModelDecisions = &n
		case k == "admissions":
			return fmt.Errorf("%s.admissions must be a whole number from 0 to %d", ExpansionOption,
				MaxExpansionAdmissions)
		case k == "model_decisions":
			return fmt.Errorf("%s.model_decisions must be a whole number from 0 to %d", ExpansionOption,
				MaxExpansionModelDecisions)
		default:
			return fmt.Errorf("%s accepts only admissions and model_decisions", ExpansionOption)
		}
	}

	c.Expansion = &set
	return nil
}

// ExpansionLimits returns how many assets a run admits by itself and how many
// candidates it asks the main model about: options.expansion, or Unlimited
// for what it does not set.
func (c *Config) ExpansionLimits() (admissions, modelDecisions int) {
	admissions, modelDecisions = Unlimited, Unlimited
	if c == nil || c.Expansion == nil {
		return admissions, modelDecisions
	}
	if c.Expansion.Admissions != nil {
		admissions = *c.Expansion.Admissions
	}
	if c.Expansion.ModelDecisions != nil {
		modelDecisions = *c.Expansion.ModelDecisions
	}
	return admissions, modelDecisions
}
