// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package brute

import (
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// What altering a name gave, counted for the session's summary line.
const (
	altNames     = iota // names that guesses were made from
	altNoGuesses        // names the settings gave no guess for
	altGuesses          // guessed names DNS was asked about
	altResolved         // guessed names that exist, stored and sent on
)

// altKeys name each count in the summary line.
var altKeys = []string{"names", "no_guesses", "guesses", "resolved"}

// guessQueries is how many of a name's guesses DNS is asked about at a time.
const guessQueries = 10

type alts struct {
	name    string
	log     *slog.Logger
	chars   string
	source  *et.Source
	summary *support.Tallies
}

func NewFQDNAlterations() et.Plugin {
	d := &alts{
		name:  "FQDN-Alterations",
		chars: "abcdefghijklmnopqrstuvwxyz0123456789-",
		source: &et.Source{
			Name:       "FQDN-Alterations",
			Confidence: 0,
		},
	}
	// a session's summary is logged when it ends, so a run shows whether
	// names were altered, how many guesses that made and how many exist
	d.summary = support.NewCountTallies("names altered", altKeys, &d.log)
	return d
}

func (d *alts) Name() string {
	return d.name
}

func (d *alts) Start(r et.Registry) error {
	d.log = r.Log().WithGroup("plugin").With("name", d.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       d,
		Name:         d.name + "-Handler",
		Position:     13,
		MaxInstances: support.MaxHandlerInstances,
		Transforms:   []string{"fqdn"},
		EventType:    oam.FQDN,
		Callback:     d.check,
	}); err != nil {
		return err
	}

	d.log.Info("Plugin started")
	return nil
}

func (d *alts) Stop() {
	d.summary.FlushAll()
	d.log.Info("Plugin stopped")
}

func (d *alts) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	cfg := e.Session.Config()
	if cfg != nil && (!cfg.BruteForcing || !cfg.Alterations) {
		return nil
	}

	if e.Meta == nil {
		return nil
	}

	var dom string
	name := strings.ToLower(strings.TrimSpace(fqdn.Name))
	if a, conf := e.Session.Scope().IsAssetInScope(fqdn, 0); conf == 0 || a == nil {
		return nil
	} else if dfqdn, ok := a.(*oamdns.FQDN); !ok || dfqdn == nil {
		return nil
	} else {
		dom = dfqdn.Name
	}

	since, err := support.TTLStartTime(cfg, "FQDN", "FQDN", d.name)
	if err != nil {
		return err
	}

	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		return nil
	}

	guesses := stringset.New()
	defer guesses.Close()

	if cfg.FlipWords && len(cfg.AltWordlist) > 0 {
		guesses.InsertMany(flipWords(name, cfg.AltWordlist)...)
	}
	if cfg.FlipNumbers {
		guesses.InsertMany(flipNumbers(name)...)
	}
	if cfg.AddNumbers {
		guesses.InsertMany(appendNumbers(name)...)
	}
	if cfg.AddWords && len(cfg.AltWordlist) > 0 {
		guesses.InsertMany(addPrefixWords(name, cfg.AltWordlist)...)
		guesses.InsertMany(addSuffixWords(name, cfg.AltWordlist)...)
	}
	if distance := cfg.EditDistance; distance > 0 {
		guesses.InsertMany(fuzzyLabelSearches(name, distance, d.chars)...)
	}
	guesses.Remove(dom)
	guesses.Remove(name)

	names := guesses.Slice()
	if len(names) == 0 {
		d.summary.Record(e.Session, altNoGuesses)
		return nil
	}
	d.summary.Record(e.Session, altNames)
	d.summary.Add(e.Session, altGuesses, len(names))

	// only a guess that exists is stored: the others are names nobody has
	found := d.resolved(e, names)
	if e.Session.Done() {
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, d.source)

	if assets := d.store(e, found); len(assets) > 0 {
		d.summary.Add(e.Session, altResolved, len(assets))
		d.process(e, assets)
	}
	return nil
}

// resolved returns, in order, the guesses that DNS has an address or an
// alias for. It asks the session's resolvers (support.NameExists), which
// leave out the names that only a wildcard answers for, guessQueries names
// at a time.
func (d *alts) resolved(e *et.Event, guesses []string) []string {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var found []string

	ctx := e.Session.Ctx()
	slots := make(chan struct{}, guessQueries)
	for _, guess := range guesses {
		if e.Session.Done() {
			break
		}

		slots <- struct{}{}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() { <-slots }()

			if support.NameExists(ctx, name) {
				mu.Lock()
				found = append(found, name)
				mu.Unlock()
			}
		}(guess)
	}
	wg.Wait()

	slices.Sort(found)
	return found
}

func (d *alts) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, d.source, d.name, d.name+"-Handler")
}

func (d *alts) process(e *et.Event, fqdns []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, fqdns, d.source)
}

// flipWords flips prefixes and suffixes found within the provided name.
func flipWords(name string, words []string) []string {
	names := strings.SplitN(name, ".", 2)
	subdomain := names[0]
	domain := names[1]

	parts := strings.Split(subdomain, "-")
	if len(parts) < 2 {
		return []string{}
	}

	var guesses []string
	for _, k := range words {
		guesses = append(guesses, k+"-"+strings.Join(parts[1:], "-")+"."+domain)
	}
	for _, k := range words {
		guesses = append(guesses, strings.Join(parts[:len(parts)-1], "-")+"-"+k+"."+domain)
	}
	return guesses
}

// flipNumbers flips numbers in a subdomain name.
func flipNumbers(name string) []string {
	n := name
	parts := strings.SplitN(n, ".", 2)
	// Find the first character that is a number
	first := strings.IndexFunc(parts[0], unicode.IsNumber)
	if first < 0 {
		return []string{}
	}

	var guesses []string
	// Flip the first number and attempt a second number
	for i := range 10 {
		sf := n[:first] + strconv.Itoa(i) + n[first+1:]
		guesses = append(guesses, secondNumberFlip(sf, first+1)...)
	}
	// Take the first number out
	guesses = append(guesses, secondNumberFlip(n[:first]+n[first+1:], -1)...)
	return guesses
}

func secondNumberFlip(name string, minIndex int) []string {
	parts := strings.SplitN(name, ".", 2)
	// Find the second character that is a number
	last := strings.LastIndexFunc(parts[0], unicode.IsNumber)
	if last < 0 || last < minIndex {
		return []string{name}
	}

	var guesses []string
	// Flip those numbers and send out the mutations
	for i := range 10 {
		guesses = append(guesses, name[:last]+strconv.Itoa(i)+name[last+1:])
	}
	// Take the second number out
	guesses = append(guesses, name[:last]+name[last+1:])
	return guesses
}

// appendNumbers appends a number to a subdomain name.
func appendNumbers(name string) []string {
	parts := strings.SplitN(name, ".", 2)

	parts[0] = strings.Trim(parts[0], "-")
	if parts[0] == "" {
		return []string{}
	}

	var guesses []string
	for i := range 10 {
		guesses = append(guesses, addSuffix(parts, strconv.Itoa(i))...)
	}
	return guesses
}

// addSuffixWords appends a suffix to a subdomain name.
func addSuffixWords(name string, words []string) []string {
	parts := strings.SplitN(name, ".", 2)

	parts[0] = strings.Trim(parts[0], "-")
	if parts[0] == "" {
		return []string{}
	}

	var guesses []string
	for _, word := range words {
		guesses = append(guesses, addSuffix(parts, word)...)
	}
	return guesses
}

// addPrefixWords appends a subdomain name to a prefix.
func addPrefixWords(name string, words []string) []string {
	name = strings.Trim(name, "-")
	if name == "" {
		return []string{}
	}

	var guesses []string
	for _, word := range words {
		guesses = append(guesses, addPrefix(name, word)...)
	}
	return guesses
}

func addSuffix(parts []string, suffix string) []string {
	return []string{
		parts[0] + suffix + "." + parts[1],
		parts[0] + "-" + suffix + "." + parts[1],
	}
}

func addPrefix(name, prefix string) []string {
	return []string{
		prefix + name,
		prefix + "-" + name,
	}
}

// fuzzyLabelSearches returns new names generated by making slight
// mutations to the provided name.
func fuzzyLabelSearches(name string, distance int, chars string) []string {
	parts := strings.SplitN(name, ".", 2)

	var results []string
	if len(parts) < 2 {
		return results
	}

	results = append(results, parts[0])
	for range distance {
		var conv []string

		conv = append(conv, additions(results, chars)...)
		conv = append(conv, deletions(results)...)
		conv = append(conv, substitutions(results, chars)...)
		results = append(results, conv...)
	}

	var guesses []string
	for _, alt := range results {
		if label := strings.Trim(alt, "-"); label != "" {
			guesses = append(guesses, label+"."+parts[1])
		}
	}
	return guesses
}

// additions inserts each of chars at every position of each label. Every
// guess is built in a new slice: building it in the label's own runes
// would change the label for the guesses that follow.
func additions(set []string, chars string) []string {
	var guesses []string
	for _, str := range set {
		rstr := []rune(str)

		for i := 0; i <= len(rstr); i++ {
			for _, c := range chars {
				temp := make([]rune, 0, len(rstr)+1)
				temp = append(temp, rstr[:i]...)
				temp = append(temp, c)
				temp = append(temp, rstr[i:]...)
				guesses = append(guesses, string(temp))
			}
		}
	}

	return guesses
}

// deletions removes each character of each label in turn.
func deletions(set []string) []string {
	var guesses []string

	for _, str := range set {
		rstr := []rune(str)

		for i := range rstr {
			temp := make([]rune, 0, len(rstr)-1)
			temp = append(temp, rstr[:i]...)
			temp = append(temp, rstr[i+1:]...)
			if del := string(temp); del != "" {
				guesses = append(guesses, del)
			}
		}
	}

	return guesses
}

// substitutions replaces each character of each label with each of chars.
func substitutions(set []string, chars string) []string {
	var guesses []string
	for _, str := range set {
		rstr := []rune(str)

		for i := range rstr {
			for _, c := range chars {
				temp := slices.Clone(rstr)
				temp[i] = c
				guesses = append(guesses, string(temp))
			}
		}
	}

	return guesses
}
