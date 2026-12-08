// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package lookalike computes the registered domain names one typing mistake
// away from a domain, as the lookalike collection and lens both need.
package lookalike

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	"golang.org/x/net/publicsuffix"
)

var rulesJSON = semantics.File("lookalikes.json")

// Rules are the typo models and limits from lookalikes.json.
type Rules struct {
	License        string   `json:"_license"`
	About          string   `json:"_about"`
	TypoSource     string   `json:"typo_source"`
	KeyboardRows   []string `json:"keyboard_rows"`
	TLDs           []string `json:"tlds"`
	TLDSource      string   `json:"tld_source"`
	MinLabelLength int      `json:"min_label_length"`
	MaxCandidates  int      `json:"max_candidates"`
	// Homoglyphs are pairs of spellings a reader takes for one another
	// (rn and m), and LureWords the words a combosquat adds to a name
	// (login, secure); only Imitations reads them.
	Homoglyphs      [][2]string `json:"homoglyphs"`
	HomoglyphSource string      `json:"homoglyph_source"`
	LureWords       []string    `json:"lure_words"`
	ComboSource     string      `json:"combo_source"`
	adjacent        map[rune]string
}

// LoadRules returns the lookalike rules.
var LoadRules = sync.OnceValues(func() (Rules, error) {
	var r Rules
	if err := graph.DecodeStrict(rulesJSON, &r); err != nil {
		return r, fmt.Errorf("lookalikes.json: %w", err)
	}
	if len(r.KeyboardRows) == 0 || r.MinLabelLength < 1 || r.MaxCandidates < 1 ||
		!strings.HasPrefix(r.TypoSource, "https://") || !strings.HasPrefix(r.TLDSource, "https://") {
		return r, errors.New("lookalikes.json: keyboard_rows, limits and sources are required")
	}
	if len(r.Homoglyphs) == 0 || len(r.LureWords) == 0 ||
		!strings.HasPrefix(r.HomoglyphSource, "https://") || !strings.HasPrefix(r.ComboSource, "https://") {
		return r, errors.New("lookalikes.json: homoglyphs, lure_words and their sources are required")
	}
	for _, h := range r.Homoglyphs {
		if h[0] == "" || h[1] == "" || h[0] == h[1] {
			return r, fmt.Errorf("lookalikes.json: homoglyph pair %q needs two different spellings", h)
		}
	}

	r.adjacent = map[rune]string{}
	for i, row := range r.KeyboardRows {
		keys := []rune(row)
		for j, k := range keys {
			var near []rune
			if j > 0 {
				near = append(near, keys[j-1])
			}
			if j+1 < len(keys) {
				near = append(near, keys[j+1])
			}
			// The keys above and below in a staggered layout.
			for _, other := range []int{i - 1, i + 1} {
				if other < 0 || other >= len(r.KeyboardRows) {
					continue
				}

				o := []rune(r.KeyboardRows[other])
				for _, x := range []int{j - 1, j, j + 1} {
					if x >= 0 && x < len(o) {
						near = append(near, o[x])
					}
				}
			}

			r.adjacent[k] = string(near)
		}
	}

	return r, nil
})

// Split returns a registered domain's first label and its public suffix.
func Split(domain string) (string, string, bool) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	reg, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil || reg != domain {
		return "", "", false
	}

	label, suffix, ok := strings.Cut(domain, ".")
	return label, suffix, ok
}

// Candidates returns the registered domains that look like domain: one
// typing mistake away from its first label under the same suffix, and the
// same label under the other suffixes in the rules, sorted and without the
// domain itself, at most the rules' maximum. A label shorter than the
// rules' minimum has none.
func (r Rules) Candidates(domain string) []string {
	out := r.lookalikes(domain, true)
	if len(out) > r.MaxCandidates {
		out = out[:r.MaxCandidates]
	}
	return out
}

// Typos returns every registered domain one typing mistake away from
// domain's first label under the same suffix, sorted and without the
// domain itself. The same label under another suffix is not a typo: real
// sibling domains are often that.
func (r Rules) Typos(domain string) []string {
	return r.lookalikes(domain, false)
}

// The kinds of Imitation.
const (
	ImitationTypo      = "typo"
	ImitationHomoglyph = "homoglyph"
	ImitationCombo     = "combo"
)

// Imitation is a registered domain that imitates another: how (Kind), and
// for a combosquat the lure word it adds (Detail), for a homoglyph the
// spelling it swapped ("rn for m").
type Imitation struct {
	Kind   string
	Detail string
}

// Imitations returns the registered domains under domain's suffix that
// imitate it: its typos (Typos), its first label with one look-alike
// spelling swapped (Homoglyphs, either way), and its first label with a
// lure word before or after it, with or without a hyphen (LureWords). A
// name that is more than one kind keeps the first, in that order. A label
// shorter than the rules' minimum has none.
func (r Rules) Imitations(domain string) map[string]Imitation {
	label, suffix, ok := Split(domain)
	if !ok || len([]rune(label)) < r.MinLabelLength || strings.HasPrefix(label, "xn--") {
		return nil
	}

	out := map[string]Imitation{}
	add := func(l, kind, detail string) {
		if !validLabel(l) || l == label {
			return
		}
		if _, ok := out[l+"."+suffix]; !ok {
			out[l+"."+suffix] = Imitation{Kind: kind, Detail: detail}
		}
	}
	for _, t := range r.Typos(domain) {
		if l, _, ok := strings.Cut(t, "."); ok {
			add(l, ImitationTypo, "")
		}
	}
	for _, h := range r.Homoglyphs {
		for _, swap := range [][2]string{{h[0], h[1]}, {h[1], h[0]}} {
			for i := 0; ; {
				j := strings.Index(label[i:], swap[0])
				if j < 0 {
					break
				}
				at := i + j
				add(label[:at]+swap[1]+label[at+len(swap[0]):], ImitationHomoglyph, swap[1]+" for "+swap[0])
				i = at + 1
			}
		}
	}
	for _, w := range r.LureWords {
		for _, l := range []string{label + w, label + "-" + w, w + label, w + "-" + label} {
			add(l, ImitationCombo, w)
		}
	}

	return out
}

// lookalikes computes the typos of a domain and, with suffixes, the same
// label under the rules' other suffixes.
func (r Rules) lookalikes(domain string, suffixes bool) []string {
	label, suffix, ok := Split(domain)
	if !ok || len([]rune(label)) < r.MinLabelLength || strings.HasPrefix(label, "xn--") {
		return nil
	}

	set := map[string]bool{}
	add := func(l, s string) {
		if validLabel(l) && (l != label || s != suffix) {
			set[l+"."+s] = true
		}
	}

	keys := []rune(label)
	for i := range keys {
		// Deletion.
		add(string(keys[:i])+string(keys[i+1:]), suffix)
		// Transposition with the next character.
		if i+1 < len(keys) && keys[i] != keys[i+1] {
			t := append([]rune{}, keys...)
			t[i], t[i+1] = t[i+1], t[i]
			add(string(t), suffix)
		}
		// Substitution by an adjacent key.
		for _, k := range r.adjacent[keys[i]] {
			add(string(keys[:i])+string(k)+string(keys[i+1:]), suffix)
		}
	}
	// Insertion: a key next to either neighbor, or the previous key typed
	// twice.
	for i := 0; i <= len(keys); i++ {
		var ins []rune
		if i > 0 {
			ins = append(ins, keys[i-1])
			ins = append(ins, []rune(r.adjacent[keys[i-1]])...)
		}
		if i < len(keys) {
			ins = append(ins, []rune(r.adjacent[keys[i]])...)
		}
		for _, k := range ins {
			add(string(keys[:i])+string(k)+string(keys[i:]), suffix)
		}
	}
	if suffixes {
		for _, tld := range r.TLDs {
			add(label, tld)
		}
	}

	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}

	sort.Strings(out)
	return out
}

// validLabel reports whether l can be a DNS label of a registered domain.
func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}
