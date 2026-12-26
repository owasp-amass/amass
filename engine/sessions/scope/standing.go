// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"context"
	"strconv"
	"sync"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// Bounds of the standing lookups, which read the database: the relations of
// an asset and the assets a connected check visits, the assets held for
// reconsideration, and how long one round's reads may take.
const (
	connectedMaxEdges    = 50
	connectedMaxVisited  = 300
	standingMaxHeld      = 100000
	standingQueryTimeout = 10 * time.Second
)

// standings caches what the standing lookups found, valid until the scope
// grows, and holds the assets the gate kept from a handler, to reconsider
// when it does.
type standings struct {
	sync.Mutex
	version   uint64
	of        map[string]standingEntry
	connected map[string]standingEntry
	held      map[string]*dbt.Entity
	// judging is set while the held assets are judged, and again when the
	// scope grew since that began (grown)
	judging, again bool
}

type standingEntry struct {
	version  uint64
	standing et.Standing
	ok       bool
}

// scopeable reports whether the scope judges an asset by itself.
func scopeable(a oam.Asset) bool {
	switch v := a.(type) {
	case *oamgen.Identifier:
		return v.Type == oamgen.EmailAddress
	}
	switch a.AssetType() {
	case oam.FQDN, oam.IPAddress, oam.Netblock, oam.AutonomousSystem, oam.Organization, oam.StreetAddress,
		oam.Phone, oam.DomainRecord, oam.IPNetRecord, oam.AutnumRecord, oam.TLSCertificate, oam.URL:
		return true
	}
	return false
}

// StandingOf implements et.Admitter. An asset stands as Standing reports when
// the scope takes it in or a decision was made about it; otherwise it takes
// the best standing of the assets it hangs off (semantics standing.json),
// read by rounds (walkStandings). One the scope cannot judge, of a type with no
// rules there, is NotGoverned.
func (s *Scope) StandingOf(e *dbt.Entity) et.Standing {
	if e == nil || e.Asset == nil {
		return et.Unconsidered
	}
	return s.walkStandings(s.ctx(), []*dbt.Entity{e})[0]
}

// ctx is the session's context, or the background one without a session.
func (s *Scope) ctx() context.Context {
	if s.Session != nil {
		return s.Session.Ctx()
	}
	return context.Background()
}

// standingVersion is the scope's version: cached standings of an earlier one
// are judged again.
func (s *Scope) standingVersion() uint64 {
	s.st.Lock()
	defer s.st.Unlock()
	return s.st.version
}

// betterStanding returns the stronger of two standings.
func betterStanding(a, b et.Standing) et.Standing {
	rank := func(st et.Standing) int {
		switch st {
		case et.InScope:
			return 5
		case et.StandingAdmitted:
			return 4
		case et.StandingPending:
			return 3
		case et.StandingExamined:
			return 2
		case et.StandingRejected:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// InFootprint reports whether a standing is in the footprint: in scope, or
// admitted into it.
func InFootprint(st et.Standing) bool {
	return st == et.InScope || st == et.StandingAdmitted
}

// ConnectedWithin implements et.Admitter: whether the asset is linked to the
// footprint within hops relations, either way. The walk reads at most
// connectedMaxEdges relations of an asset and visits at most
// connectedMaxVisited assets.
func (s *Scope) ConnectedWithin(e *dbt.Entity, hops int) bool {
	if e == nil || hops < 1 || s.Session == nil || s.Session.DB() == nil {
		return false
	}
	if InFootprint(s.StandingOf(e)) {
		return true
	}

	s.st.Lock()
	version := s.st.version
	key := e.ID + "|" + strconv.Itoa(hops)
	if c, ok := s.st.connected[key]; ok && c.version == version {
		s.st.Unlock()
		return c.ok
	}
	s.st.Unlock()

	ok := s.connected(e, hops)
	s.st.Lock()
	if s.st.connected == nil {
		s.st.connected = map[string]standingEntry{}
	}
	s.st.connected[key] = standingEntry{version: version, ok: ok}
	s.st.Unlock()
	return ok
}

func (s *Scope) connected(start *dbt.Entity, hops int) bool {
	ctx, cancel := context.WithTimeout(s.Session.Ctx(), standingQueryTimeout)
	defer cancel()

	// one round per hop: the frontier's relations, the assets at their ends
	// and those assets' standings, each read for the whole frontier at once
	visited := map[string]bool{start.ID: true}
	frontier := []*dbt.Entity{start}
	for depth := 0; depth < hops && len(frontier) > 0; depth++ {
		ids, err := s.neighbors(ctx, frontier, visited)
		if err != nil || len(ids) == 0 {
			return false
		}
		byID, err := s.entities(ctx, ids)
		if err != nil {
			return false
		}

		var next []*dbt.Entity
		for _, id := range ids {
			if n := byID[id]; n != nil {
				next = append(next, n)
			}
		}
		for _, st := range s.walkStandings(ctx, next) {
			if InFootprint(st) {
				return true
			}
		}
		frontier = next
	}
	return false
}

// Hold implements et.Admitter: the gate kept a handler from the asset, so it
// is queued again once the scope grows to take it in.
func (s *Scope) Hold(e *dbt.Entity) {
	if e == nil {
		return
	}
	s.st.Lock()
	defer s.st.Unlock()
	if s.st.held == nil {
		s.st.held = map[string]*dbt.Entity{}
	}
	if len(s.st.held) < standingMaxHeld {
		s.st.held[e.ID] = e
	}
}

// grown marks the scope as grown, so cached standings are judged again, and
// has the held assets judged. An expansion admits many assets at once: rather
// than judge everything held for each, one judging runs at a time, and one
// more follows it when the scope grew meanwhile. The assets it releases are
// so queued again once or twice, not once for each admission.
func (s *Scope) grown() {
	s.st.Lock()
	defer s.st.Unlock()

	s.st.version++
	s.st.again = true
	if s.st.judging {
		return
	}
	s.st.judging = true
	for s.st.again {
		s.st.again = false
		s.st.Unlock()
		s.judgeHeld()
		s.st.Lock()
	}
	s.st.judging = false
}

// judgeHeld queues each held asset that the scope now takes in. The handlers
// that ran on it before run on it again, and some count on that: they passed
// over a neighbor of the asset that was outside the scope then.
func (s *Scope) judgeHeld() {
	s.st.Lock()
	held := make([]*dbt.Entity, 0, len(s.st.held))
	for _, e := range s.st.held {
		held = append(held, e)
	}
	s.st.Unlock()
	if len(held) == 0 || s.Session == nil || s.Session.Backlog() == nil {
		return
	}

	// the held assets are judged together, by rounds
	for i, st := range s.walkStandings(s.ctx(), held) {
		if !InFootprint(st) {
			continue
		}
		s.st.Lock()
		delete(s.st.held, held[i].ID)
		s.st.Unlock()
		_ = s.Session.Backlog().Enqueue(held[i])
	}
}
