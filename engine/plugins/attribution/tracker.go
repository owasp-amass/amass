// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/ai/classify"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// tracker schedules attribution passes for one session.
type tracker struct {
	p       *plugin
	sess    et.Session
	mode    string
	journal *review.Journal
	// model is the ownership model trained from review decisions, if any.
	model *classify.LinearModel

	mu sync.Mutex
	// orgs are the in-scope organizations this session touched; they seed the
	// ownership-attribution pass.
	orgs map[string]*dbt.Entity
	// allOrgs are every organization this session touched, in scope or not;
	// they seed the duplicate search, since the enumeration created or
	// re-touched them and so their duplicates are ours to raise.
	allOrgs map[string]*dbt.Entity
	// dupProcessed are the organizations the incremental duplicate/identity
	// pass has already compared, with what identified each at the time, so
	// each debounced pass does only the orgs touched since the last one, or
	// better identified since (reconsider), and proposals accumulate mid-run
	// without re-scanning what was already raised. dupSince is the time the
	// store's changes were read up to.
	dupProcessed map[string]string
	dupSince     time.Time
	// allPersons are every person this session touched; they seed the
	// person-duplicate search. personProcessed is its incremental cursor.
	allPersons      map[string]*dbt.Entity
	personProcessed map[string]struct{}
	// counted is the adapter the passes read through, counting its reads for
	// the log, and lasting keeps what they read from one pass to the next.
	counted oamrepo.Adapter
	lasting *graph.LastingCache
	// passes counts the passes; every canary-th one also searches each
	// organization without the lasting cache and compares
	// (options.ai.attribution_canary_every). Zero never does.
	passes  int
	canary  int
	gen     uint64
	pending bool
	first   time.Time
	last    time.Time
	// ended is when the last pass ended and took how long it ran, so the
	// next one waits in proportion (passSpacing)
	ended time.Time
	took  time.Duration
}

func (t *tracker) enabled() *tracker {
	if t.mode == config.AttributionOff {
		return nil
	}

	return t
}

func (t *tracker) busy() bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.pending
}

// touch records a signal and schedules a pass. A pending pass counts as
// session work, so the enumeration is not reported finished before it runs.
func (t *tracker) touch(ent *dbt.Entity) {
	t.mu.Lock()
	defer t.mu.Unlock()

	switch ent.Asset.AssetType() {
	case oam.Organization:
		// Seed the duplicate search from every organization the session
		// touches, in scope or not: the enumeration caused the write, so its
		// duplicates are ours to raise. Scope still gates ownership
		// attribution below, which is about the target's own organizations.
		t.allOrgs[ent.ID] = ent
		if _, conf := t.sess.Scope().IsAssetInScope(ent.Asset, 0); conf > 0 {
			t.orgs[ent.ID] = ent
		}
	case oam.Person:
		// Seed the person-duplicate search from every person the run touched.
		t.allPersons[ent.ID] = ent
	}
	if len(t.orgs) == 0 {
		return
	}

	now := time.Now()
	t.gen++
	t.last = now
	if !t.pending {
		t.pending, t.first = true, now
		t.sess.Stats().AddBackground(1)
		go func() {
			defer support.Guard(t.sess, "attribution: a pass over the signals")
			t.run()
		}()
	}
}

// run waits for the signals to settle, then runs passes until no new signal
// arrived during the last one.
func (t *tracker) run() {
	for {
		t.mu.Lock()
		wait := t.nextWait(time.Now())
		t.mu.Unlock()
		if wait > 0 {
			select {
			case <-t.sess.Ctx().Done():
				t.finish()
				return
			case <-time.After(wait):
			}

			continue
		}
		if t.sess.Done() {
			t.finish()
			return
		}

		t.mu.Lock()
		gen := t.gen
		orgs := make([]*dbt.Entity, 0, len(t.orgs))
		for _, o := range t.orgs {
			orgs = append(orgs, o)
		}

		t.mu.Unlock()

		start := time.Now()
		t.pass(orgs)

		t.mu.Lock()
		t.ended, t.took = time.Now(), time.Since(start)
		if t.gen == gen {
			t.pending = false
			t.sess.Stats().AddBackground(-1)
			t.mu.Unlock()
			return
		}

		t.first = time.Now()
		t.mu.Unlock()
	}
}

// nextWait is how long to wait before the next pass: until the signals
// have been still for the quiet time, or the oldest waiting one has
// waited the longest it may, and in any case until passSpacing times the
// last pass's run has gone by since it ended. The caller holds t.mu.
func (t *tracker) nextWait(now time.Time) time.Duration {
	wait := min(t.last.Add(t.p.quiet).Sub(now), t.first.Add(t.p.maxWait).Sub(now))
	if !t.ended.IsZero() {
		wait = max(wait, t.ended.Add(passSpacing*t.took).Sub(now))
	}
	return wait
}

func (t *tracker) finish() {
	t.mu.Lock()
	if t.pending {
		t.pending = false
		t.sess.Stats().AddBackground(-1)
	}
	t.mu.Unlock()

	if t.sess.Done() {
		t.p.drop(t)
	}
}

// pass attributes each in-scope organization's ownership gaps.
func (t *tracker) pass(orgs []*dbt.Entity) {
	ctx, cancel := context.WithTimeout(t.sess.Ctx(), passTimeout)
	defer cancel()

	adapter := oamrepo.New(t.sess.DB(), t.sess.Config())
	if t.lasting == nil {
		t.counted = adapter
		t.counted.Stats = &oamrepo.ReadStats{}
		t.lasting = graph.NewLastingCache(t.counted)
	}

	// a duplicate waiting for its merge is not searched on its own
	waiting := t.quietMerges(ctx, adapter)
	t.passes++
	canary := t.canary > 0 && t.passes%t.canary == 0
	// what a person approved in review, read once for the pass
	approved, _, _ := support.PersonScopeDecisions(t.journal)
	waitingGains := t.pendingGains()
	for _, o := range orgs {
		if ctx.Err() != nil {
			return
		}
		if _, wait := waiting[o.ID]; wait {
			continue
		}

		// each organization's reads are counted on their own, for the log,
		// and read after the cache has dropped what changed since the last
		// search, the writes this pass made included
		t.counted.Stats.Reset()
		start := time.Now()
		g, err := t.lasting.Refresh(ctx)
		if err != nil && !errors.Is(err, graph.ErrUnsupported) {
			t.sess.Log().Warn("AI attribution reads without its lasting cache", "error", err.Error())
		}

		org, err := g.GetAsset(ctx, o.ID)
		if err != nil {
			continue
		}

		var want *lens.OwnershipGapReport
		if canary {
			want = t.uncachedSearch(ctx, adapter, org)
		}

		policy := review.AttributionPolicy{Mode: t.mode, Anchors: t.sess.Config().Domains()}
		if t.model != nil {
			policy.Model = ai.OwnershipModel{LinearModel: t.model}
		}

		res, err := review.AttributeOwnership(ctx, g, oamrepo.Catalog{}, org, t.counted, t.journal, policy)
		if err != nil {
			t.sess.Log().Error("AI attribution failed", "org", graph.AssetLabel(org), "error", err,
				slog.Group("plugin", "name", t.p.name))
		} else if want != nil {
			t.compareCanary(org, *want, res.Report)
		}
		reads, took, byMethod := t.counted.Stats.Summary()
		t.sess.Log().Info("AI attribution pass", "organization", graph.AssetLabel(org),
			"footprint", res.Report.Footprint, "candidates", len(res.Report.Candidates),
			"lens_reads", res.Report.Reads, "db_reads", reads, "db_took", took.Round(time.Millisecond).String(),
			"db_reads_by_method", byMethod, "took", time.Since(start).Round(time.Millisecond).String())
		if res.Unanchored {
			continue
		}
		t.admitApproved(ctx, org, approved)
		t.settleGains(ctx, org, waitingGains)
		for _, a := range res.Applied {
			if !a.Existed {
				t.sess.Log().Info("AI attribution recorded an ownership", "type", a.Proposal.AssetType,
					"asset", a.Proposal.Asset, "owner", a.Proposal.Owner,
					"confidence", review.ProposalConfidence(a.Proposal), "proposal", a.Proposal.ID,
					slog.Group("plugin", "name", t.p.name))
			}

			t.widenScope(ctx, a)
		}
		for _, p := range res.Rejected {
			t.sess.Log().Info("AI attribution rejected an ownership", "type", p.AssetType, "asset", p.Asset,
				"owner", p.Owner, "model", p.ModelID, "score", p.ModelScore, "proposal", p.ID,
				slog.Group("plugin", "name", t.p.name))
		}
		if len(res.Queued) > 0 {
			attrs := []any{"proposals", len(res.Queued), "org", graph.AssetLabel(org), "journal", t.journal.Path}
			if res.Partial {
				// the footprint was cut short, so nothing was applied
				attrs = append(attrs, "footprint_cut_short", res.Report.Reason)
			}
			if res.OneSided > 0 {
				// enough signals, all of them one party's word
				attrs = append(attrs, "one_partys_word", res.OneSided)
			}
			t.sess.Log().Info("AI attribution left ownership proposals for review",
				append(attrs, slog.Group("plugin", "name", t.p.name))...)
		}
	}

	// Raise duplicate and identity proposals for the organizations touched
	// since the last pass, so they accumulate for review mid-run instead of
	// only at drain. Record-only: the next pass's quietMerges applies the
	// strong ones whose organizations have gone unwritten.
	t.incrementalProposals(ctx, adapter)
	t.incrementalPersonProposals(ctx, adapter)
}

// uncachedSearch searches org's ownership gaps with a cache for this search
// alone, for the canary to compare with the lasting cache's search.
func (t *tracker) uncachedSearch(ctx context.Context, adapter oamrepo.Adapter,
	org graph.Asset) *lens.OwnershipGapReport {
	report, err := lens.SearchOwnershipGaps(ctx, graph.Cached(adapter), oamrepo.Catalog{}, org)
	if err != nil {
		t.sess.Log().Warn("AI attribution canary search failed", "organization", graph.AssetLabel(org),
			"error", err.Error())
		return nil
	}

	return &report
}

// compareCanary warns when the lasting cache's search found other than the
// search without it. Writes other handlers made between the two searches
// can also explain a difference.
func (t *tracker) compareCanary(org graph.Asset, want, got lens.OwnershipGapReport) {
	want.Reads, got.Reads = 0, 0
	if reflect.DeepEqual(want, got) {
		t.sess.Log().Info("AI attribution canary matched", "organization", graph.AssetLabel(org))
		return
	}

	t.sess.Log().Warn("AI attribution canary found the lasting cache's search differs", "organization",
		graph.AssetLabel(org), "footprint", got.Footprint, "footprint_uncached", want.Footprint,
		"candidates", len(got.Candidates), "candidates_uncached", len(want.Candidates),
		"truncated", got.Truncated, "truncated_uncached", want.Truncated)
}
