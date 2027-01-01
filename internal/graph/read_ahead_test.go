// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// orderedGraph answers for any asset by its ID, and counts the reads made
// and the assets they brought.
type orderedGraph struct {
	*countingGraph
	reads, brought int
	// busy has more relations than one batch read brings
	busy string
}

func (o *orderedGraph) read(n int) {
	o.reads++
	o.brought += n
}

func (o *orderedGraph) GetAsset(_ context.Context, id string) (Asset, error) {
	o.read(1)
	return Asset{ID: id}, nil
}

func (o *orderedGraph) GetAssets(_ context.Context, ids []string) (map[string]Asset, error) {
	o.read(len(ids))
	out := map[string]Asset{}
	for _, id := range ids {
		out[id] = Asset{ID: id}
	}
	return out, nil
}

func evidenceNamed(id string, n int) []Evidence {
	var out []Evidence
	for i := range n {
		out = append(out, Evidence{ID: fmt.Sprintf("%s-%d", id, i), SubjectID: id})
	}
	return out
}

func (o *orderedGraph) Evidence(_ context.Context, id string, limit int) ([]Evidence, error) {
	o.read(1)
	return evidenceNamed(id, min(limit, 3)), nil
}

func (o *orderedGraph) EvidenceForAssets(_ context.Context, ids []string, limit int) (map[string][]Evidence, error) {
	o.read(len(ids))
	out := map[string][]Evidence{}
	for _, id := range ids {
		out[id] = evidenceNamed(id, min(limit, 3))
	}
	return out, nil
}

// pageOf is the relation from an asset to the one page it leads to.
func pageOf(id string) []Relation {
	return []Relation{{ID: "e-" + id, FromID: id, ToID: "page-" + id}}
}

func (o *orderedGraph) Edges(_ context.Context, id, _, _ string, _ time.Time) ([]Relation, error) {
	o.read(1)
	if id == o.busy {
		return append(pageOf(id), Relation{ID: "e2-" + id, FromID: id, ToID: "page2-" + id}), nil
	}
	return pageOf(id), nil
}

func (o *orderedGraph) EdgesForAssets(_ context.Context, ids []string, _, _ string, _ time.Time,
	_ int) (map[string][]Relation, map[string]bool, error) {
	o.read(len(ids))
	out, more := map[string][]Relation{}, map[string]bool{}
	for _, id := range ids {
		out[id] = pageOf(id)
		if id == o.busy {
			more[id] = true
		}
	}
	return out, more, nil
}

func orderedIDs(n int) []string {
	ids := make([]string, 0, n)
	for i := range n {
		ids = append(ids, fmt.Sprintf("a%04d", i))
	}
	return ids
}

func newOrdered() (*orderedGraph, Graph) {
	o := &orderedGraph{countingGraph: &countingGraph{calls: map[string]int{}}}
	return o, Cached(o)
}

// A reader that goes through a thousand assets one at a time makes a dozen
// reads, and each asset has its own answer.
func TestReadInOrderReadsAhead(t *testing.T) {
	ctx := context.Background()
	ids := orderedIDs(1000)
	for name, read := range map[string]func(g Graph, id string) string{
		"assets": func(g Graph, id string) string { a, _ := g.GetAsset(ctx, id); return a.ID },
		"evidence": func(g Graph, id string) string {
			ev, _ := g.Evidence(ctx, id, 10)
			if len(ev) != 3 {
				return "too few"
			}
			return ev[2].SubjectID
		},
		"edges": func(g Graph, id string) string {
			es, _ := g.Edges(ctx, id, "out", "file", time.Time{})
			return es[0].FromID
		},
	} {
		inner, g := newOrdered()
		ReadInOrder(g, ids)
		for _, id := range ids {
			if got := read(g, id); got != id {
				t.Fatalf("%s: the answer for %s is %q's", name, id, got)
			}
		}
		if inner.reads > 12 || inner.brought != len(ids) {
			t.Errorf("%s: %d reads brought %d assets, want at most 12 reads that bring each of %d once", name,
				inner.reads, inner.brought, len(ids))
		}
	}
}

// A reader that asks for few of the assets, or in no order, is not made to
// read all of them.
func TestReadAheadStopsWhenItIsNotWanted(t *testing.T) {
	ctx := context.Background()
	ids := orderedIDs(5000)
	inner, g := newOrdered()
	ReadInOrder(g, ids)
	asked := 0
	for i := 0; i < len(ids); i += 25 {
		_, _ = g.Evidence(ctx, ids[i], 10)
		asked++
	}
	if inner.reads != asked || inner.brought > 4*asked {
		t.Errorf("%d assets asked for: %d reads brought %d", asked, inner.reads, inner.brought)
	}
}

// The assets the relations lead to are lined up as well: a lens reads the
// pages of each host, then what is recorded of each page.
func TestReadAheadFollowsRelations(t *testing.T) {
	ctx := context.Background()
	ids := orderedIDs(1000)
	inner, g := newOrdered()
	ReadInOrder(g, ids)
	for _, id := range ids {
		es, _ := g.Edges(ctx, id, "out", "file", time.Time{})
		ev, _ := g.Evidence(ctx, es[0].ToID, 5)
		if ev[0].SubjectID != "page-"+id {
			t.Fatalf("the page of %s has the evidence of %s", id, ev[0].SubjectID)
		}
	}
	if inner.reads > 40 {
		t.Errorf("%d reads for the pages of %d hosts", inner.reads, len(ids))
	}
}

// An asset with more relations than a batch brings is read by itself, whole.
func TestReadAheadReadsABusyAssetWhole(t *testing.T) {
	ctx := context.Background()
	ids := orderedIDs(100)
	inner, g := newOrdered()
	inner.busy = ids[50]
	ReadInOrder(g, ids)
	for _, id := range ids {
		want := 1
		if id == inner.busy {
			want = 2
		}
		if es, _ := g.Edges(ctx, id, "in", "", time.Time{}); len(es) != want {
			t.Errorf("%s has %d relations, want %d", id, len(es), want)
		}
	}
}

// Readers ask for different amounts of the same evidence: it is read once,
// unless one asks for more than was read.
func TestCachedEvidenceServesEveryLimit(t *testing.T) {
	ctx := context.Background()
	inner, g := newOrdered()
	for limit, want := range map[int]int{1: 1, 2: 2, 50: 3, 5000: 3} {
		if ev, _ := g.Evidence(ctx, "a", limit); len(ev) != want {
			t.Errorf("up to %d gave %d, want %d", limit, len(ev), want)
		}
	}
	if inner.reads != 1 {
		t.Errorf("the evidence was read %d times", inner.reads)
	}

	full := evidenceResult{evidence: evidenceNamed("a", 10), limit: 10}
	if _, enough := full.first(11); enough {
		t.Error("evidence cut at its limit was taken for all there is")
	}
}

// Looked up ahead, a URL is resolved from memory whether it is stored or
// not.
func TestLookUpURLsAnswersResolveAsset(t *testing.T) {
	ctx := context.Background()
	inner := &countingGraph{calls: map[string]int{}}
	g := Cached(inner)
	urls := []string{"https://www.example.com/", "https://missing.example.com/"}
	for range 2 {
		if err := LookUpURLs(ctx, g, urls); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []int{1, 0} {
		res, err := g.(AssetResolver).ResolveAsset(ctx, AssetSelector{Type: "URL", Field: "url", Value: urls[i]}, 2)
		if err != nil || len(res.Candidates) != want || (res.Status == "matched") != (want == 1) {
			t.Errorf("%s: %+v, %v", urls[i], res, err)
		}
	}
	if inner.calls["urls"] != 1 || inner.calls["resolve"] != 0 {
		t.Errorf("the lookups were %v, want one of both", inner.calls)
	}
	if _, _ = g.(AssetResolver).ResolveAsset(ctx, AssetSelector{Type: "URL", Field: "url",
		Value: "https://other.example.com/"}, 2); inner.calls["resolve"] != 1 {
		t.Error("a URL nobody looked up was not asked for")
	}
}

// A shared reading is made once, by one of the requests that want it at
// once, and one that failed or was cut short is made again.
func TestRememberedIsMadeOnce(t *testing.T) {
	ctx := context.Background()
	_, g := newOrdered()
	inside, goOn := make(chan struct{}), make(chan struct{})
	first := make(chan string)
	go func() {
		v, _ := Remembered(ctx, g, "footprint", func() (string, bool, error) {
			close(inside)
			<-goOn
			return "made", true, nil
		})
		first <- v
	}()
	<-inside

	second := make(chan string)
	go func() {
		v, _ := Remembered(ctx, g, "footprint", func() (string, bool, error) { return "made twice", true, nil })
		second <- v
	}()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Remembered(stopped, g, "footprint", func() (string, bool, error) { return "", true, nil }); !errors.Is(err,
		context.Canceled) {
		t.Errorf("a request that stopped waited on: %v", err)
	}
	close(goOn)
	if a, b := <-first, <-second; a != "made" || b != "made" {
		t.Errorf("the requests have %q and %q", a, b)
	}

	made := 0
	for _, keep := range []bool{false, false, true, true} {
		_, _ = Remembered(ctx, g, "partial", func() (int, bool, error) { made++; return made, keep, nil })
	}
	if made != 3 {
		t.Errorf("made %d times, want again until it may be kept", made)
	}
	made = 0
	for range 2 {
		_, _ = Remembered(ctx, g, "failed", func() (int, bool, error) { made++; return 0, true, errors.New("no") })
	}
	if made != 2 {
		t.Errorf("a failure was kept")
	}
}

// What a request asked for before another refreshed the lasting cache may be
// out of date, so it is not kept, and a change drops the shared readings.
func TestLastingCacheKeepsNothingFromBeforeARefresh(t *testing.T) {
	ctx := context.Background()
	inner := &changingGraph{countingGraph: &countingGraph{calls: map[string]int{}}}
	lc := NewLastingCache(inner)
	g, err := lc.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	shared := func() {
		_, _ = Remembered(ctx, g, "footprint", func() (int, bool, error) { made++; return made, true, nil })
	}
	shared()
	shared()
	if err := LookUpURLs(ctx, g, []string{"https://missing.example.com/"}); err != nil {
		t.Fatal(err)
	}

	c := g.(*cachedGraph)
	began := c.began()
	inner.changes = GraphChanges{IDs: []string{"z"}, Types: []string{"URL"}}
	if _, err := lc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	c.put(began, assetKey("late"), Asset{ID: "late"})
	if _, kept := c.get(assetKey("late")); kept {
		t.Error("an answer from before the refresh was kept")
	}
	if shared(); made != 2 {
		t.Errorf("the shared reading was made %d times, want again after a change", made)
	}
	for key := range c.entries {
		if strings.HasPrefix(key, kindURL) {
			t.Errorf("%q was kept though a URL changed", key)
		}
	}
}
