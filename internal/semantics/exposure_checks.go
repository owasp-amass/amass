// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

//go:embed exposure_checks.json
var exposureChecksJSON []byte

// ExposureProperty on a URL names the exposure check its answer matched.
const ExposureProperty = "exposure"

// ExposureCheck is one well-known path whose answer exposes something.
type ExposureCheck struct {
	Kind    string `json:"kind"`
	Title   string `json:"title"`
	Path    string `json:"path"`
	Pattern string `json:"pattern"`
	Source  string `json:"source"`
	re      *regexp.Regexp
}

// Matches reports whether an answer's body is what the check finds.
func (c ExposureCheck) Matches(body []byte) bool { return c.re != nil && c.re.Match(body) }

// ExposureChecks is the exposure check catalog. Loaded from
// exposure_checks.json; see that file's _about.
type ExposureChecks struct {
	License  string          `json:"_license"`
	About    string          `json:"_about"`
	MaxBytes int             `json:"max_bytes"`
	Checks   []ExposureCheck `json:"checks"`
}

// Title returns the title of the checks of a kind, or the kind.
func (c ExposureChecks) Title(kind string) string {
	for _, ch := range c.Checks {
		if ch.Kind == kind {
			return ch.Title
		}
	}
	return kind
}

// Kinds returns the check kinds, once each, in catalog order.
func (c ExposureChecks) Kinds() []string {
	var out []string
	seen := map[string]bool{}
	for _, ch := range c.Checks {
		if !seen[ch.Kind] {
			seen[ch.Kind] = true
			out = append(out, ch.Kind)
		}
	}
	return out
}

var loadExposureChecks = sync.OnceValue(func() ExposureChecks {
	var c ExposureChecks
	dec := json.NewDecoder(bytes.NewReader(exposureChecksJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("exposure_checks.json: " + err.Error())
	}
	if c.MaxBytes <= 0 || len(c.Checks) == 0 {
		panic("exposure_checks.json: max_bytes and checks are required")
	}
	seen := map[string]bool{}
	for i, ch := range c.Checks {
		if ch.Kind == "" || ch.Title == "" || !strings.HasPrefix(ch.Path, "/") || seen[ch.Path] ||
			!strings.HasPrefix(ch.Source, "https://") {
			panic("exposure_checks.json: check " + ch.Path + " needs a kind, a title, a unique path and an https source")
		}
		re, err := regexp.Compile(ch.Pattern)
		if err != nil || ch.Pattern == "" {
			panic("exposure_checks.json: check " + ch.Path + " has no valid pattern")
		}
		seen[ch.Path] = true
		c.Checks[i].re = re
	}
	return c
})

// ExposureChecksCatalog returns the exposure check catalog.
func ExposureChecksCatalog() ExposureChecks { return loadExposureChecks() }
