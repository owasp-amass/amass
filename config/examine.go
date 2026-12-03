// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "fmt"

// ExamineOption is the options object that bounds the examination of the
// domains a run leaves for review as possible domains of the organization:
// options.examine.candidates is how many of them a run looks up (their
// registration and their addresses), and options.examine.names how many
// names already known under one of them are looked up with it.
const ExamineOption = "examine"

// The examination's limits when options.examine does not set them, and the
// most it accepts.
const (
	DefaultExamineCandidates = 25
	DefaultExamineNames      = 100
	MaxExamineCandidates     = 1000
	MaxExamineNames          = 10000
)

// ExamineSettings is options.examine. A limit that is not set is nil.
type ExamineSettings struct {
	Candidates *int `json:"candidates,omitempty"`
	Names      *int `json:"names,omitempty"`
}

// loadExamineSettings reads options.examine: an object with candidates, a
// whole number from 0 to MaxExamineCandidates, and names, one from 0 to
// MaxExamineNames. With candidates at 0 no domain is examined.
func (c *Config) loadExamineSettings(cfg *Config) error {
	raw, ok := c.Options[ExamineOption]
	if !ok {
		return nil
	}
	obj, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must be an object, such as {candidates: 25, names: 100}", ExamineOption)
	}

	var set ExamineSettings
	for k, v := range obj {
		n, ok := v.(int)
		switch {
		case k == "candidates" && ok && n >= 0 && n <= MaxExamineCandidates:
			set.Candidates = &n
		case k == "names" && ok && n >= 0 && n <= MaxExamineNames:
			set.Names = &n
		case k == "candidates":
			return fmt.Errorf("%s.candidates must be a whole number from 0 to %d", ExamineOption, MaxExamineCandidates)
		case k == "names":
			return fmt.Errorf("%s.names must be a whole number from 0 to %d", ExamineOption, MaxExamineNames)
		default:
			return fmt.Errorf("%s accepts only candidates and names", ExamineOption)
		}
	}

	c.Examine = &set
	return nil
}

// ExamineLimits returns how many candidate domains a run examines and how
// many known names under each: options.examine, or the defaults for what it
// does not set.
func (c *Config) ExamineLimits() (candidates, names int) {
	candidates, names = DefaultExamineCandidates, DefaultExamineNames
	if c == nil || c.Examine == nil {
		return candidates, names
	}
	if c.Examine.Candidates != nil {
		candidates = *c.Examine.Candidates
	}
	if c.Examine.Names != nil {
		names = *c.Examine.Names
	}
	return candidates, names
}
