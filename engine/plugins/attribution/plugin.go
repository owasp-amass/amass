// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package attribution records ownership the evidence supports while an
// enumeration runs. When assets that carry ownership signals arrive, it
// finds the ownership gaps of the session's in-scope organizations, writes
// the strong proposals with an amass-ai source, widens the scope the same
// way the Horizontals plugin does, and leaves the rest in the review
// journal. It merges the duplicate organizations the evidence supports
// once no session has written to them for a while, and the rest of those
// the evidence supports once the enumeration's other work has drained. It
// needs no model.
package attribution

import (
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/ai"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

const (
	// defaultQuiet is how long the signals must be still before a pass runs.
	defaultQuiet = 5 * time.Second
	// defaultMaxWait bounds how long a busy enumeration waits for a pass.
	defaultMaxWait = time.Minute
	// passTimeout bounds one pass over every in-scope organization.
	passTimeout = 3 * time.Minute
	// passSpacing is how many times as long as the last pass took the
	// tracker waits after it before the next: a pass over a large footprint
	// (8 s, say) is followed by 32 s with none, so attribution takes at most
	// a fifth of a core however busy the enumeration is.
	passSpacing = 4
)

// signalTypes are the asset types whose arrival can create or complete an
// ownership signal.
var signalTypes = []oam.AssetType{oam.Organization, oam.Person, oam.ContactRecord, oam.DomainRecord,
	oam.IPNetRecord, oam.AutnumRecord, oam.FQDN, oam.IPAddress, oam.TLSCertificate}

type plugin struct {
	name    string
	log     *slog.Logger
	lookup  func(string) (string, bool)
	quiet   time.Duration
	maxWait time.Duration
	// mergeCheck is how often the merge watcher checks for drained work;
	// zero turns duplicate merging off.
	mergeCheck time.Duration
	// othersWait bounds how long auto mode waits for other sessions before
	// recording proposals without applying them.
	othersWait time.Duration
	// mergeQuiet is how long the organizations of a strong merge proposal
	// must go unwritten before it is applied mid-run (quietMerges).
	mergeQuiet time.Duration
	// mergeMu lets one session's merge pass run at a time.
	mergeMu  sync.Mutex
	mu       sync.Mutex
	sessions map[uuid.UUID]*tracker
}

// NewAttribution returns the ownership attribution plugin.
func NewAttribution() et.Plugin {
	return &plugin{name: "AI-Attribution", lookup: os.LookupEnv, quiet: defaultQuiet, maxWait: defaultMaxWait,
		mergeCheck: defaultMergeCheck, othersWait: defaultOthersWait, mergeQuiet: defaultMergeQuiet,
		sessions: map[uuid.UUID]*tracker{}}
}

func (p *plugin) Name() string {
	return p.name
}

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)
	for _, t := range signalTypes {
		if err := r.RegisterHandler(&et.Handler{
			Plugin:       p,
			Name:         p.name + "-" + string(t) + "-Handler",
			Position:     50,
			MaxInstances: support.MinHandlerInstances,
			Transforms:   []string{string(oam.Organization)},
			EventType:    t,
			Callback:     p.check,
		}); err != nil {
			return err
		}
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() {
	p.log.Info("Plugin stopped")
}

// check notes an arriving signal; the pass itself runs in the background.
func (p *plugin) check(e *et.Event) error {
	if e == nil || e.Session == nil || e.Entity == nil || e.Entity.Asset == nil {
		return nil
	}
	if t := p.tracker(e.Session); t != nil {
		t.touch(e.Entity)
	}

	return nil
}

// tracker returns the session's tracker, or nil when attribution is off.
func (p *plugin) tracker(sess et.Session) *tracker {
	p.mu.Lock()
	defer p.mu.Unlock()

	for id, t := range p.sessions {
		if t.sess.Done() && !t.busy() {
			delete(p.sessions, id)
		}
	}
	if t, ok := p.sessions[sess.ID()]; ok {
		return t.enabled()
	}
	if sess.Done() {
		return nil
	}

	mode, _, err := sess.Config().AIAttribution(p.lookup)
	t := &tracker{p: p, sess: sess, mode: mode, canary: sess.Config().AIAttributionCanaryEvery(p.lookup),
		orgs: map[string]*dbt.Entity{}, allOrgs: map[string]*dbt.Entity{}, dupProcessed: map[string]string{},
		allPersons: map[string]*dbt.Entity{}, personProcessed: map[string]struct{}{}}
	switch {
	case err != nil:
		sess.Log().Error("AI attribution is off", "error", err, slog.Group("plugin", "name", p.name))
		t.mode = config.AttributionOff
	case mode != config.AttributionOff:
		t.journal = support.ReviewJournal(sess, p.lookup)
		model, err := ai.OwnershipKind.LoadFor(t.journal)
		if err != nil {
			sess.Log().Error("AI attribution uses its rules", "error", err, slog.Group("plugin", "name", p.name))
		} else if model != nil {
			sess.Log().Info("AI attribution decides with an ownership model", "model", model.ModelID,
				slog.Group("plugin", "name", p.name))
		}

		t.model = model
		if p.mergeCheck > 0 {
			// Counted before the watcher starts, so the session cannot be
			// reported finished in between.
			sess.Stats().AddBackground(1)
			go func() {
				defer support.Guard(sess, "attribution: watching for merges")
				t.watchMerges()
			}()
		}
	}

	p.sessions[sess.ID()] = t
	return t.enabled()
}

// drop lets go of an ended session's tracker and what its passes kept, the
// lasting cache above all, rather than keeping them until another session's
// event arrives.
func (p *plugin) drop(t *tracker) {
	p.mu.Lock()
	if p.sessions[t.sess.ID()] == t {
		delete(p.sessions, t.sess.ID())
	}
	p.mu.Unlock()

	// emptied, not nil: an event or a merge watcher that already holds the
	// tracker may still touch it
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lasting = nil
	t.orgs, t.allOrgs, t.allPersons = map[string]*dbt.Entity{}, map[string]*dbt.Entity{}, map[string]*dbt.Entity{}
	t.dupProcessed, t.personProcessed = map[string]string{}, map[string]struct{}{}
}
