// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package registrant analyzes the registrant fields of a WHOIS/RDAP record.
// It has one home so both the collection engine (the WHOIS plugin) and the
// read-only lenses can tell a real registrant from a privacy-proxy service or a
// redaction placeholder — a distinction correlation must make, because many
// unrelated domains share the same privacy-proxy "organization" (for example
// "Domains By Proxy, LLC") and clustering on it would merge strangers
// (ai-design-principles.md, principles 8, 11 & 12). The wording and the
// service names it knows are data (semantics privacy_services.json). It
// imports only the standard library and that catalog, so it never pulls the
// engine into a lens.
package registrant

import (
	"regexp"
	"strings"
	"sync"
	"unicode"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// PrivacyMatch holds details about why a value was flagged.
type PrivacyMatch struct {
	Indicator string // human-readable label for the match
	Pattern   string // pattern that matched (for debugging/telemetry)
}

// PrivacyDetection is the result of analyzing a single WHOIS field value.
type PrivacyDetection struct {
	IsPlaceholder bool
	Score         int            // higher = more confident placeholder/redaction/privacy proxy
	Matches       []PrivacyMatch // which indicators triggered
	Normalized    string         // normalized value inspected
}

// IsPrivacyProxyName reports whether a registrant name or organization looks
// like a privacy-proxy service or a redaction placeholder rather than a real
// owner. It is the convenience a correlator uses to refuse clustering on such a
// value.
func IsPrivacyProxyName(value string) bool {
	return DetectRegistrantPlaceholder(value).IsPlaceholder
}

// DetectRegistrantPlaceholder analyzes a WHOIS registrant field value and detects
// whether it looks like a privacy/redaction placeholder or privacy-proxy service.
//
// Typical usage: call this for each registrant field (name/org/email/address/phone).
func DetectRegistrantPlaceholder(value string) PrivacyDetection {
	n := normalizeWHOISValue(value)
	if n == "" {
		return PrivacyDetection{
			IsPlaceholder: false,
			Score:         0,
			Matches:       nil,
			Normalized:    n,
		}
	}

	// a real organization whose name the lists or the pair rule match
	cat := catalog()
	for _, name := range cat.exceptions {
		if strings.Contains(n, name) {
			return PrivacyDetection{Normalized: n}
		}
	}

	var (
		score   int
		matches []PrivacyMatch
	)

	add := func(points int, indicator, pattern string) {
		score += points
		matches = append(matches, PrivacyMatch{
			Indicator: indicator,
			Pattern:   pattern,
		})
	}

	// the wording registries put in place of a registrant, and the names
	// of privacy and proxy services, are strong signals by themselves
	// a domain or a mail address writes the wording without its spaces
	// (data protected as dataprotected.example)
	squashed := ""
	if !strings.Contains(n, " ") {
		squashed = squash(n)
	}
	for _, phrase := range cat.phrases {
		if strings.Contains(n, phrase) ||
			(squashed != "" && strings.Contains(phrase, " ") && strings.Contains(squashed, squash(phrase))) {
			add(10, phraseLabel(phrase), phrase)
		}
	}
	// so is a name that pairs two of the words such services are named
	// with ("Privacy Protect", "Proxy Guard", "WhoisGuard")
	if first, second, ok := cat.pair(n); ok {
		add(10, "PRIVACY_SERVICE_WORD_PAIR", first+" "+second)
	}

	// registrar boilerplate and common redaction formats
	for _, r := range placeholderPatterns {
		if r.re.MatchString(n) {
			add(r.points, r.indicator, r.re.String())
		}
	}

	// heuristic: email-like redactions (e.g., "redacted@privacy", "email hidden", etc.)
	if looksLikeEmailRedaction(n) {
		add(7, "EMAIL_REDACTED_HEURISTIC", "looksLikeEmailRedaction")
	}

	// heuristic: phone redaction patterns (e.g., "+1.0000000000", "000-000-0000")
	if looksLikePhonePlaceholder(n) {
		add(5, "PHONE_PLACEHOLDER_HEURISTIC", "looksLikePhonePlaceholder")
	}

	isPlaceholder := score >= 10
	return PrivacyDetection{
		IsPlaceholder: isPlaceholder,
		Score:         score,
		Matches:       matches,
		Normalized:    n,
	}
}

// placeholderPatterns are registrar boilerplate and common redaction
// formats. They are broad on purpose, anchored by words such as privacy,
// redacted and proxy, and most do not make a placeholder by themselves.
var placeholderPatterns = []struct {
	re        *regexp.Regexp
	points    int
	indicator string
}{
	{regexp.MustCompile(`\bredacted\b.*\bprivacy\b`), 12, "REDACTED_PRIVACY_PHRASE"},
	{regexp.MustCompile(`\b(privac|proxy|protect)\w*\b.*\bservice\b`), 8, "PRIVACY_PROXY_SERVICE_PHRASE"},
	{regexp.MustCompile(`\b(gdpr)\b.*\b(redact|mask|withhold)\w*\b`), 10, "GDPR_REDACTION_PHRASE"},
	{regexp.MustCompile(`\b(whois)\b.*\b(privacy|protected|guard)\b`), 8, "WHOIS_PRIVACY_PHRASE"},
	{regexp.MustCompile(`\b(contact)\b.*\b(privacy|proxy)\b`), 8, "CONTACT_PRIVACY_PROXY_PHRASE"},
	{regexp.MustCompile(`\b(privacy)\b.*\b(please|use|via|through)\b.*\b(form|email|web)\b`), 6, "PRIVACY_CONTACT_FORM_BOILERPLATE"},
	{regexp.MustCompile(`^(n\s*/\s*a|na|none|null|unknown|[-–—]+)$`), 4, "GENERIC_EMPTY_PLACEHOLDER"},
}

var (
	// "redacted@redacted", "privacy@privacy", "masked@masked": very common
	// in what a privacy proxy publishes
	emailRedaction = regexp.MustCompile(`\b(redacted|privacy|masked|protected|withheld)\b[^ ]*@[^ ]*\b(redacted|privacy|masked|protected|withheld)\b`)
	// "xxxxx@xxxxx"
	emailMask = regexp.MustCompile(`\b[x\*]{3,}@\b[x\*]{3,}\b`)
	// all zeros or repeated digits in common phone formats
	phoneZeros = regexp.MustCompile(`\b(\+?\d{1,3}[-. ]?)?(0{3,}[-. ]?){2,}\b`)
)

// services is the privacy service catalog, its values normalized the way a
// registrant value is before the two are compared.
type services struct {
	phrases    []string // redaction wording and service names
	first      []string // the pair rule's word stems
	second     []string
	exceptions []string
}

var catalog = sync.OnceValue(func() services {
	c := semantics.PrivacyServicesCatalog()
	norm := func(lists ...[]string) []string {
		var out []string
		for _, l := range lists {
			for _, v := range l {
				out = append(out, normalizeWHOISValue(v))
			}
		}
		return out
	}
	return services{
		phrases:    norm(c.Redactions, c.Services),
		first:      norm(c.Pair.First),
		second:     norm(c.Pair.Second),
		exceptions: norm(c.Exceptions),
	}
})

// pair reports the words of a normalized value that the pair rule matches:
// a word that starts with one of the first stems, and another word that
// starts with a different one of the second stems or, as in "whoisguard",
// the rest of the same word holding one.
func (s services) pair(n string) (string, string, bool) {
	words := strings.FieldsFunc(n, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for i, w := range words {
		for _, f := range s.first {
			if !strings.HasPrefix(w, f) {
				continue
			}
			for _, sec := range s.second {
				if strings.Contains(w[len(f):], sec) {
					return f, sec, true
				}
			}
			for j, other := range words {
				for _, sec := range s.second {
					// two words, and not the same stem twice
					if j != i && sec != f && strings.HasPrefix(other, sec) {
						return w, other, true
					}
				}
			}
		}
	}
	return "", "", false
}

// phraseLabel is the indicator of a catalog phrase in a detection's matches.
func phraseLabel(phrase string) string {
	return strings.ToUpper(strings.Join(strings.FieldsFunc(phrase, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), "_"))
}

func normalizeWHOISValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	// lowercase and collapse to a canonical token stream:
	// - convert punctuation to spaces
	// - collapse multiple spaces
	// - keep ascii letters/digits; allow some unicode letters/digits too
	var b strings.Builder
	b.Grow(len(s))

	prevSpace := false
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			prevSpace = false
		case r == '@' || r == '.' || r == '+' || r == '-' || r == '_' || r == '/':
			// keep common email/phone/url-ish characters to help heuristics,
			// but treat most punctuation as space
			b.WriteRune(r)
			prevSpace = false
		default:
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		}
	}

	out := strings.TrimSpace(b.String())
	// collapse whitespace to single spaces
	out = strings.Join(strings.Fields(out), " ")
	return out
}

func looksLikeEmailRedaction(n string) bool {
	// common phrases
	if strings.Contains(n, "email hidden") ||
		strings.Contains(n, "email redacted") ||
		strings.Contains(n, "redacted email") ||
		strings.Contains(n, "email withheld") {
		return true
	}

	return emailRedaction.MatchString(n) || emailMask.MatchString(n)
}

func looksLikePhonePlaceholder(n string) bool {
	if phoneZeros.MatchString(n) {
		return true
	}

	// explicit placeholder words
	if strings.Contains(n, "phone hidden") ||
		strings.Contains(n, "phone redacted") ||
		strings.Contains(n, "number withheld") ||
		strings.Contains(n, "withheld") && strings.Contains(n, "phone") {
		return true
	}
	return false
}

// squash keeps only the letters and digits of a value, for comparing
// wording with a domain or an address that writes it without spaces.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}
