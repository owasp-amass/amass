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
	"unicode"
)

//go:embed award_keys.json
var awardKeysJSON []byte

// AwardKeyPattern recognizes one source's funding records by their IDs.
type AwardKeyPattern struct {
	Source  string `json:"source"`
	Pattern string `json:"pattern"`
	Whole   bool   `json:"whole,omitempty"`
	re      *regexp.Regexp
}

// AwardKeys are the patterns that find the award number in a funding
// record's ID. Loaded from award_keys.json; see that file's _about.
type AwardKeys struct {
	License  string            `json:"_license"`
	About    string            `json:"_about"`
	Patterns []AwardKeyPattern `json:"patterns"`
	Sources  []string          `json:"sources"`
}

// Key returns the award number a funding record's ID names, normalized for
// comparison, and whether the record stands for the whole award. key is ""
// when no pattern matches.
func (a AwardKeys) Key(id string) (key string, whole bool) {
	for _, p := range a.Patterns {
		m := p.re.FindStringSubmatch(id)
		if m == nil {
			continue
		}
		if k := normalizeAwardKey(m[p.re.SubexpIndex("key")]); k != "" {
			return k, p.Whole
		}
	}
	return "", false
}

// normalizeAwardKey keeps an award number's letters and digits, in upper
// case.
func normalizeAwardKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	return b.String()
}

var loadAwardKeys = sync.OnceValue(func() AwardKeys {
	var a AwardKeys
	dec := json.NewDecoder(bytes.NewReader(awardKeysJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		panic("award_keys.json: " + err.Error())
	}
	if len(a.Patterns) == 0 || len(a.Sources) == 0 {
		panic("award_keys.json: patterns and sources are required")
	}
	for i, p := range a.Patterns {
		re, err := regexp.Compile(p.Pattern)
		if err != nil || p.Source == "" || re.SubexpIndex("key") < 0 {
			panic("award_keys.json: pattern " + p.Pattern + " needs a source and a key group")
		}
		a.Patterns[i].re = re
	}
	return a
})

// AwardKeysCatalog returns the award number patterns.
func AwardKeysCatalog() AwardKeys { return loadAwardKeys() }
