// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"slices"
	"time"
)

// A lens goes through thousands of assets, reading what is stored about each.
// Asked one asset at a time, the database spends longer on the asking than
// on the answers. A cached graph that knows the order its reader goes in
// (ReadInOrder) reads a run of the next assets with the one asked for, and
// the lens is written as if it read one at a time.

// maxReadAhead is the most assets one read brings.
const maxReadAhead = 512

// ReadInOrder tells a cached graph (Cached) that its reader is about to go
// through the assets ids in this order. Any other graph ignores it.
func ReadInOrder(g Graph, ids []string) {
	c, ok := g.(*cachedGraph)
	if !ok || len(ids) < 2 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	order := &readOrder{runs: map[string]*readRun{}, next: map[string]*readOrder{}}
	c.follow(order, ids)
}

// readOrder is a list of assets read one after another, with how each kind
// of read is going through it.
type readOrder struct {
	ids  []string
	runs map[string]*readRun
	// next are the assets at the far ends of the relations read for this
	// order's assets, by the kind of read: a reader of each host's pages
	// goes through the pages of one host after those of another.
	next map[string]*readOrder
}

type orderPlace struct {
	order *readOrder
	at    int
}

// readRun is how one kind of read goes through an order: how many assets
// the last read brought, and how many of those nobody has asked for yet.
type readRun struct {
	size, unused, read int
}

// readAhead is a cached answer that was read before anyone asked for it.
type readAhead struct {
	value any
	run   *readRun
	read  int
}

// follow adds ids to an order. An asset another order has moves to this one,
// the latest that says when it is read. The caller holds the lock.
func (c *cachedGraph) follow(order *readOrder, ids []string) {
	if c.places == nil {
		c.places = map[string]orderPlace{}
	}
	for _, id := range ids {
		if c.places[id].order == order {
			continue
		}
		c.places[id] = orderPlace{order: order, at: len(order.ids)}
		order.ids = append(order.ids, id)
	}
}

// asked takes out of a cached answer what was kept for the read-ahead, and
// counts the answer as wanted. The caller holds the lock.
func (c *cachedGraph) asked(key string, v any) any {
	a, ok := v.(readAhead)
	if !ok {
		return v
	}
	if a.run.read == a.read {
		a.run.unused--
	}
	c.entries[key] = a.value
	return a.value
}

// batch returns the assets to read when id is asked for: id alone, or a run
// of its order starting with it that leaves out what is already kept. A run
// doubles while the last one was mostly wanted and halves when it was not,
// so a reader that skips most of the order costs little more than one that
// asks for each asset by itself.
func (c *cachedGraph) batch(id, kind string, key func(id string) string) ([]string, *readRun) {
	c.mu.Lock()
	defer c.mu.Unlock()
	place, ok := c.places[id]
	if !ok || len(c.entries) >= maxCached {
		return []string{id}, nil
	}

	run := place.order.runs[kind]
	switch {
	case run == nil:
		run = &readRun{size: 1}
		place.order.runs[kind] = run
	case run.unused*2 <= run.size:
		run.size = min(run.size*2, maxReadAhead)
	default:
		run.size = max(run.size/2, 1)
	}

	ids := []string{id}
	for i, other := range place.order.ids[place.at+1:] {
		// not far past what is already kept, to look for more
		if len(ids) >= run.size || i >= maxReadAhead+run.size {
			break
		}
		if _, kept := c.entries[key(other)]; !kept && other != id {
			ids = append(ids, other)
		}
	}
	run.read++
	run.unused = len(ids) - 1
	return ids, run
}

// keep stores the answers of a batch: the first asset's as asked for, the
// rest as read ahead.
func (c *cachedGraph) keep(began int, ids []string, run *readRun, key func(id string) string, answer func(id string) (any, bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if began != c.age {
		return
	}
	for i, id := range ids {
		v, ok := answer(id)
		if !ok || len(c.entries) >= maxCached {
			continue
		}
		if i > 0 && run != nil {
			v = readAhead{value: v, run: run, read: run.read}
		}
		c.entries[key(id)] = v
	}
}

// evidenceRead is how much of an asset's evidence a cached graph reads at
// least: readers ask for different amounts of the same, and all but a few
// assets have less than any of them asks for.
const evidenceRead = 200

// evidenceResult is an asset's evidence, up to the limit it was read with.
type evidenceResult struct {
	evidence []Evidence
	limit    int
}

// first gives up to limit of the evidence, and whether enough was read to
// say.
func (r evidenceResult) first(limit int) ([]Evidence, bool) {
	n := len(r.evidence)
	return slices.Clone(r.evidence[:min(limit, n)]), limit <= r.limit || n < r.limit
}

// evidenceAhead reads the evidence of id with that of the assets after it.
func (c *cachedGraph) evidenceAhead(ctx context.Context, id string, limit int) ([]Evidence, error) {
	limit = max(limit, evidenceRead)
	ids, run := c.batch(id, "v", evidenceKey)
	began := c.began()
	read := map[string][]Evidence{}
	var err error
	if len(ids) == 1 {
		read[id], err = c.inner.Evidence(ctx, id, limit)
	} else {
		read, err = c.inner.EvidenceForAssets(ctx, ids, limit)
	}
	if err != nil {
		return nil, err
	}

	c.keep(began, ids, run, evidenceKey, func(id string) (any, bool) {
		if read[id] == nil {
			read[id] = []Evidence{}
		}
		return evidenceResult{evidence: read[id], limit: limit}, true
	})
	return read[id], nil
}

// edgesAhead reads the edges of id in one direction with those of the assets
// after it, and lines up the assets at their far ends as what comes next.
func (c *cachedGraph) edgesAhead(ctx context.Context, id, dir, label string, since time.Time) ([]Relation, error) {
	key := func(id string) string { return edgesKey(id, dir, label, since) }
	kind := edgesKey("", dir, label, since)
	ids, run := []string{id}, (*readRun)(nil)
	if dir != "both" {
		ids, run = c.batch(id, kind, key)
	}
	began := c.began()

	var read map[string][]Relation
	more := map[string]bool{id: true}
	if len(ids) > 1 {
		var err error
		if read, more, err = c.inner.EdgesForAssets(ctx, ids, dir, label, since, MaxEdgeRead); err != nil {
			return nil, err
		}
	}
	if more[id] {
		edges, err := c.inner.Edges(ctx, id, dir, label, since)
		if err != nil {
			return nil, err
		}
		if read == nil {
			read = map[string][]Relation{}
		}
		read[id] = edges
	}
	// an asset with more edges than one read brings is read by itself when
	// it is asked for
	c.keep(began, ids, run, key, func(other string) (any, bool) {
		return edgesResult{edges: read[other]}, other == id || !more[other]
	})
	if run != nil {
		c.lineUp(id, kind, ids, read)
	}
	return read[id], nil
}

// lineUp adds the far ends of the relations read for ids to what follows
// their order.
func (c *cachedGraph) lineUp(id, kind string, ids []string, read map[string][]Relation) {
	var far []string
	for _, near := range ids {
		for _, e := range read[near] {
			if e.FromID == near {
				far = append(far, e.ToID)
			} else {
				far = append(far, e.FromID)
			}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	place, ok := c.places[id]
	if !ok || len(far) == 0 {
		return
	}
	next := place.order.next[kind]
	if next == nil {
		next = &readOrder{runs: map[string]*readRun{}, next: map[string]*readOrder{}}
		place.order.next[kind] = next
	}
	c.follow(next, far)
}

// assetAhead reads the asset id with those after it.
func (c *cachedGraph) assetAhead(ctx context.Context, id string) (Asset, error) {
	ids, run := c.batch(id, "a", assetKey)
	began := c.began()
	if len(ids) > 1 {
		read, err := c.inner.GetAssets(ctx, ids)
		if err != nil {
			return Asset{}, err
		}
		c.keep(began, ids, run, assetKey, func(id string) (any, bool) { a, ok := read[id]; return a, ok })
		if a, ok := read[id]; ok {
			return a, nil
		}
	}

	a, err := c.inner.GetAsset(ctx, id)
	if err == nil {
		c.keep(began, []string{id}, nil, assetKey, func(string) (any, bool) { return a, true })
	}
	return a, err
}

// LookUpURLs finds which of urls (scheme and host in lower case) are stored
// in one read, so the reader about to resolve each of them on a cached graph
// is answered from memory. Any other graph ignores it.
func LookUpURLs(ctx context.Context, g Graph, urls []string) error {
	c, ok := g.(*cachedGraph)
	if !ok {
		return nil
	}

	var ask []string
	c.mu.Lock()
	for _, u := range urls {
		if _, kept := c.entries[urlKey(u)]; !kept {
			ask = append(ask, u)
		}
	}
	c.mu.Unlock()
	if len(ask) == 0 {
		return nil
	}

	began := c.began()
	found, err := c.inner.AssetsAtURLs(ctx, ask)
	if err != nil {
		return err
	}
	// one that is not stored is kept too, as an asset without an ID
	c.keep(began, ask, nil, urlKey, func(u string) (any, bool) { return found[u], true })
	return nil
}

// urlResolution is what resolving a URL gives when it is stored as a, or is
// not stored when a has no ID.
func urlResolution(s AssetSelector, a Asset) AssetResolution {
	out := AssetResolution{Query: s, Status: "not_found", Candidates: []OrganizationCandidate{}}
	if a.ID != "" {
		out.Status = "matched"
		out.Candidates = append(out.Candidates, OrganizationCandidate{Asset: a,
			Matches: []ResolutionMatch{{Field: s.Field, Value: s.Value}}})
	}
	return out
}

// Remembered returns what produce made for key on this cached graph before, or
// makes it now: a reading of the graph several lenses share, such as the
// assets an organization controls. Whoever takes it must not change it. Of
// requests that want the same at once, one makes it and the others wait. A
// graph that is not cached makes it anew each time, and produce reports whether
// what it made may be kept.
func Remembered[T any](ctx context.Context, g Graph, key string, produce func() (v T, keep bool, err error)) (T, error) {
	c, ok := g.(*cachedGraph)
	if !ok {
		v, _, err := produce()
		return v, err
	}

	key = kindShared + "\x00" + key
	for {
		v, made, wait := c.claim(key)
		if made {
			return v.(T), nil
		}
		if wait == nil {
			break
		}
		select {
		case <-wait:
			// made by now, unless it failed: then it is this request's turn
		case <-ctx.Done():
			var none T
			return none, ctx.Err()
		}
	}
	defer c.release(key)

	began := c.began()
	v, keep, err := produce()
	if err == nil && keep {
		c.put(began, key, v)
	}
	return v, err
}

// kindShared keys what Remembered keeps.
const kindShared = "m"

// claim returns what is kept for key, or a channel that closes when the
// request making it is done, or neither: then the caller makes it, and
// releases the key.
func (c *cachedGraph) claim(key string) (v any, made bool, wait <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.entries[key]; ok {
		return v, true, nil
	}
	if ch, ok := c.making[key]; ok {
		return nil, false, ch
	}
	if c.making == nil {
		c.making = map[string]chan struct{}{}
	}
	c.making[key] = make(chan struct{})
	return nil, false, nil
}

func (c *cachedGraph) release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	close(c.making[key])
	delete(c.making, key)
}
