// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package brute

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// What brute forcing gave, counted for the session's summary line.
const (
	wordDomains  = iota // domains and subdomains the words were tried below
	wordGuesses         // names DNS was asked about
	wordResolved        // names that exist, stored and sent on
)

// wordKeys name each count in the summary line.
var wordKeys = []string{"domains", "guesses", "resolved"}

const (
	// wordQueries is how many names DNS is asked about at a time.
	wordQueries = 50
	// wordBatch is how many names are asked about before those that exist
	// are stored and sent on. Each batch is a work item of the session, so a
	// long list shows progress.
	wordBatch = 200
)

// words is the plugin that tries each word of a list below the domains in
// scope, and below the subdomains that names were found under.
type words struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	summary *support.Tallies

	mu       sync.Mutex
	sessions map[uuid.UUID]*wordSession
}

// wordSession is what the plugin knows of one session.
type wordSession struct {
	words []string
	// lane lets one domain be tried at a time.
	lane sync.Mutex
	// below holds the labels found right below each subdomain, and tried the
	// names the words were tried below.
	below map[string]map[string]bool
	tried map[string]bool
}

// NewFQDNBruteForcing returns the DNS brute forcing plugin.
func NewFQDNBruteForcing() et.Plugin {
	w := &words{
		name:     "FQDN-Brute-Forcing",
		source:   &et.Source{Name: "FQDN-Brute-Forcing", Confidence: 100},
		sessions: map[uuid.UUID]*wordSession{},
	}
	w.summary = support.NewCountTallies("names brute forced", wordKeys, &w.log)
	return w
}

func (w *words) Name() string { return w.name }

func (w *words) Start(r et.Registry) error {
	w.log = r.Log().WithGroup("plugin").With("name", w.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       w,
		Name:         w.name + "-Handler",
		Position:     14,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{"fqdn"},
		EventType:    oam.FQDN,
		Callback:     w.check,
	}); err != nil {
		return err
	}

	w.log.Info("Plugin started")
	return nil
}

func (w *words) Stop() {
	w.summary.FlushAll()
	w.log.Info("Plugin stopped")
}

// check starts brute forcing below the name when it is a domain in scope,
// and below the subdomains that it shows to hold names.
func (w *words) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	cfg := e.Session.Config()
	if cfg == nil || !cfg.BruteForcing {
		return nil
	}
	match, conf := e.Session.Scope().IsAssetInScope(fqdn, 0)
	domain, ok := match.(*oamdns.FQDN)
	if conf == 0 || !ok {
		return nil
	}

	since, err := support.TTLStartTime(cfg, "FQDN", "FQDN", w.name)
	if err != nil {
		return err
	}
	s := w.session(e.Session)
	for _, base := range w.bases(s, cfg, e, strings.ToLower(fqdn.Name), strings.ToLower(domain.Name)) {
		var ent *dbt.Entity
		if base == strings.ToLower(fqdn.Name) {
			ent = e.Entity
		} else if ents, err := e.Session.DB().FindEntitiesByContent(e.Session.Ctx(), oam.FQDN, since, 1,
			dbt.ContentFilters{"name": base}); err == nil && len(ents) > 0 {
			ent = ents[0]
		}
		if ent != nil && support.AssetMonitoredWithinTTL(e.Session, ent, w.source, since) {
			continue
		}

		// counted before the work starts, so the session cannot be reported
		// finished in between
		batches := slices.Collect(slices.Chunk(s.words, wordBatch))
		e.Session.Stats().AddBackground(len(batches))
		w.summary.Record(e.Session, wordDomains)
		go func() {
			defer support.Guard(e.Session, "brute forcing: trying words")
			w.try(e, s, base, batches, ent)
		}()
	}
	return nil
}

// session returns what the plugin knows of the session, which is forgotten
// when the session ends.
func (w *words) session(sess et.Session) *wordSession {
	w.mu.Lock()
	defer w.mu.Unlock()

	s, ok := w.sessions[sess.ID()]
	if !ok {
		s = &wordSession{words: sess.Config().BruteWords(), below: map[string]map[string]bool{}, tried: map[string]bool{}}
		w.sessions[sess.ID()] = s
		go func() {
			defer support.Guard(sess, "brute forcing: forgetting an ended session")
			<-sess.Ctx().Done()
			w.mu.Lock()
			defer w.mu.Unlock()
			delete(w.sessions, sess.ID())
		}()
	}
	return s
}

// bases returns the names to try the words below now that name was found:
// the domain itself, and each subdomain between them once enough names were
// found right below it (config.MinForRecursive). A name that DNS did not
// answer for says nothing of the subdomains above it, and those of service
// records (_tcp) hold no hosts.
func (w *words) bases(s *wordSession, cfg *config.Config, e *et.Event, name, domain string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()

	var due []string
	add := func(base string, depth int) {
		if !s.tried[base] && (cfg.MaxDepth <= 0 || depth < cfg.MaxDepth) {
			s.tried[base] = true
			due = append(due, base)
		}
	}
	if name == domain {
		add(domain, 0)
		return due
	}
	if meta, ok := e.Meta.(*support.FQDNMeta); !cfg.Recursive || !ok || len(meta.RecordTypes) == 0 {
		return due
	}

	depth := strings.Count(name, ".") - strings.Count(domain, ".") - 1
	for label, base, ok := strings.Cut(name, "."); ok && base != domain; label, base, ok = strings.Cut(base, ".") {
		if strings.HasPrefix(base, "_") {
			return due
		}
		if s.below[base] == nil {
			s.below[base] = map[string]bool{}
		}
		s.below[base][label] = true
		if len(s.below[base]) >= cfg.MinForRecursive {
			add(base, depth)
		}
		depth--
	}
	return due
}

// try asks DNS about each word below base, a batch at a time, and stores and
// sends on the names that exist. It is the session's background work.
func (w *words) try(e *et.Event, s *wordSession, base string, batches [][]string, ent *dbt.Entity) {
	s.lane.Lock()
	defer s.lane.Unlock()

	for i, batch := range batches {
		if e.Session.Done() {
			e.Session.Stats().AddBackground(i - len(batches))
			return
		}

		names := make([]string, len(batch))
		for i, word := range batch {
			names[i] = word + "." + base
		}
		w.summary.Add(e.Session, wordGuesses, len(names))
		found := support.StoreFQDNsWithSource(e.Session, existing(e.Session, names, wordQueries), w.source, w.name,
			w.name+"-Handler")
		if len(found) > 0 {
			w.summary.Add(e.Session, wordResolved, len(found))
			support.ProcessFQDNsWithSource(e, found, w.source)
		}
		e.Session.Stats().DoneBackground(1)
	}
	if ent != nil && !e.Session.Done() {
		support.MarkAssetMonitored(e.Session, ent, w.source)
	}
}
