// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package wordlist makes wordlists from what a subject holds, for the
// tools that guess: the labels of its names, for guessing more names,
// and the segments of the paths of its web addresses, for guessing more
// pages. The words are the subject's own, a word to a line, the most
// used first; nothing is added to them.
//
// No word that may be a person's is written: a segment that begins with
// ~ or holds an @, and the segment after one that says a person follows
// (/users/, /people/, /author/...), are left out and counted.
package wordlist

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode"
)

// What a wordlist can hold.
const (
	Labels = "labels"
	Paths  = "paths"
)

// kinds are what a wordlist can hold, in the order they are written.
var kinds = []string{Labels, Paths}

// Includes lists what a wordlist can hold.
func Includes() []string { return append([]string{}, kinds...) }

// Why a word was left out.
const (
	LeftPerson   = "that may name a person"
	LeftNoDomain = "names under none of the subject's domains"
	// maxWord is the longest word written: a longer one is an ID or a
	// token, not a word another subject would use.
	maxWord = 64
)

// people are the path segments after which a segment names a person.
var people = map[string]bool{"user": true, "users": true, "people": true, "person": true, "staff": true,
	"author": true, "authors": true, "profile": true, "profiles": true, "member": true, "members": true,
	"employee": true, "employees": true, "team": true, "u": true, "~": true}

// Options say what a wordlist holds.
type Options struct {
	// Include names what is held, separated by commas: labels (when
	// empty), paths, or both.
	Include string
}

// Included are the kinds the options ask for, in the order they are
// written, or an error for one a wordlist cannot hold.
func (o Options) Included() ([]string, error) {
	asked := map[string]bool{}
	for _, word := range strings.Split(o.Include, ",") {
		word = strings.ToLower(strings.TrimSpace(word))
		if word == "" {
			continue
		}
		known := false
		for _, k := range kinds {
			known = known || k == word
		}
		if !known {
			return nil, fmt.Errorf("-include %q: a wordlist holds %s", word, strings.Join(kinds, ", "))
		}
		asked[word] = true
	}
	if len(asked) == 0 {
		return []string{Labels}, nil
	}
	var out []string
	for _, k := range kinds {
		if asked[k] {
			out = append(out, k)
		}
	}
	return out, nil
}

// Word is a word of a wordlist and how many times it was used.
type Word struct {
	Text string
	Kind string
	Used int
}

// List is a wordlist.
type List struct {
	// Words are the words, a kind after another, the most used first.
	Words []Word
	Kinds []string
	Count map[string]int
	// Left are how many words, or names, were left out, by why.
	Left map[string]int
}

// Build makes the wordlist of the names and the web addresses a subject
// holds, under its domains, that the options ask for.
func Build(names, urls, domains []string, opt Options) (List, error) {
	included, err := opt.Included()
	if err != nil {
		return List{}, err
	}
	out := List{Kinds: included, Count: map[string]int{}, Left: map[string]int{}}
	used := map[string]map[string]int{}
	for _, kind := range included {
		used[kind] = map[string]int{}
		switch kind {
		case Labels:
			for _, name := range names {
				prefix, ok := under(name, domains)
				if !ok {
					out.Left[LeftNoDomain]++
					continue
				}
				for _, label := range strings.Split(prefix, ".") {
					if word(label) {
						used[kind][label]++
					}
				}
			}
		case Paths:
			for _, raw := range urls {
				for _, segment := range segments(raw, out.Left) {
					used[kind][segment]++
				}
			}
		}
		var words []Word
		for text, n := range used[kind] {
			words = append(words, Word{Text: text, Kind: kind, Used: n})
		}
		sort.Slice(words, func(i, j int) bool {
			if words[i].Used != words[j].Used {
				return words[i].Used > words[j].Used
			}
			return words[i].Text < words[j].Text
		})
		out.Count[kind] = len(words)
		out.Words = append(out.Words, words...)
	}
	return out, nil
}

// under is what of a name comes before the longest of the domains it is
// under, in lower case: "" for a domain itself.
func under(name string, domains []string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	best := ""
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" && (name == d || strings.HasSuffix(name, "."+d)) && len(d) > len(best) {
			best = d
		}
	}
	if best == "" {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimSuffix(name, best), "."), true
}

// word reports whether text is a word worth writing: not empty, not a
// wildcard, not a number alone, not too long, and without a space or a
// control character.
func word(text string) bool {
	if text == "" || text == "*" || len(text) > maxWord {
		return false
	}
	digits := true
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
		digits = digits && unicode.IsDigit(r)
	}
	return !digits && !looksLikeID(text)
}

// looksLikeID reports whether text is a long run of hexadecimal digits
// and dashes, as a hash or a UUID is.
func looksLikeID(text string) bool {
	hex := 0
	for _, r := range text {
		switch {
		case unicode.Is(unicode.ASCII_Hex_Digit, r):
			hex++
		case r == '-':
		default:
			return false
		}
	}
	return hex >= 16
}

// segments are the words of a web address's path, decoded. One that may
// name a person is left out and counted in left.
func segments(raw string, left map[string]int) []string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	var out []string
	person := false
	for _, s := range strings.Split(u.EscapedPath(), "/") {
		text, err := url.PathUnescape(s)
		if err != nil {
			text = s
		}
		after := person
		person = people[strings.ToLower(text)]
		switch {
		case text == "" || text == "." || text == "..":
		case after || strings.HasPrefix(text, "~") || strings.Contains(text, "@"):
			left[LeftPerson]++
		case word(text):
			out = append(out, text)
		}
	}
	return out
}

// Write writes the words, a word to a line.
func (l List) Write(w io.Writer) error {
	out := bufio.NewWriter(w)
	for _, word := range l.Words {
		if _, err := fmt.Fprintln(out, word.Text); err != nil {
			return err
		}
	}
	return out.Flush()
}
