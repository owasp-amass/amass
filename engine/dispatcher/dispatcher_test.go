// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/sessions"
	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

func TestDispatchEventSchedulesEachEntityOnce(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	for _, bad := range []*et.Event{nil, {Session: sess}, {Entity: fqdn(1)}} {
		if err := d.DispatchEvent(bad); err == nil {
			t.Errorf("the incomplete event %+v was accepted", bad)
		}
	}

	ent := fqdn(1)
	if err := d.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: "first"}); err != nil {
		t.Fatal(err)
	}
	if atype, ok := woken(d); !ok || atype != oam.FQDN {
		t.Errorf("the pump was not woken for the FQDN: %v, %t", atype, ok)
	}
	if meta, err := d.meta.GetEntry(sess.id.String(), ent.ID); err != nil || meta != "first" {
		t.Errorf("the event metadata = %v, %v", meta, err)
	}

	// The same entity again is neither enqueued nor given new metadata.
	if err := d.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: "second"}); err != nil {
		t.Fatal(err)
	}
	if sess.backlog.enqueues != 1 {
		t.Errorf("enqueued %d times, want once", sess.backlog.enqueues)
	}
	if meta, _ := d.meta.GetEntry(sess.id.String(), ent.ID); meta != "first" {
		t.Errorf("the metadata became %v", meta)
	}
	if _, ok := woken(d); ok {
		t.Error("the pump was woken for an entity already scheduled")
	}
}

func TestDispatchEventDropsTheMetadataWhenEnqueueFails(t *testing.T) {
	sess := newFakeSession()
	sess.backlog.enqueueErr = errors.New("disk full")
	d := newTestDispatcher(sess)

	ent := fqdn(1)
	if err := d.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: "meta"}); err == nil {
		t.Fatal("the enqueue failure was not returned")
	}
	if _, err := d.meta.GetEntry(sess.id.String(), ent.ID); err == nil {
		t.Error("the metadata was kept for an entity that was not enqueued")
	}
}

func TestDispatchEventLeavesABusyPipelineAsleep(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	low := limitsByAssetType(oam.FQDN).LowWater
	for i := 0; i <= low; i++ {
		_ = sess.queue(oam.FQDN).Append(et.NewEventDataElement(&et.Event{}))
	}
	if err := d.DispatchEvent(&et.Event{Entity: fqdn(1), Session: sess}); err != nil {
		t.Fatal(err)
	}
	if _, ok := woken(d); ok {
		t.Errorf("the pump was woken with %d events already queued", low+1)
	}
}

func TestPumpOnceFillsThePipelineInBursts(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	for i := 1; i <= 15; i++ {
		ent := fqdn(i)
		if err := d.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: i}); err != nil {
			t.Fatal(err)
		}
	}

	burst := limitsByAssetType(oam.FQDN).PerSessBurst
	d.pumpOnce(oam.FQDN)
	q := sess.queue(oam.FQDN)
	if q.Len() != burst {
		t.Fatalf("queued %d events, want a burst of %d", q.Len(), burst)
	}
	if queued, leased, _, _ := sess.backlog.Counts(oam.FQDN); queued != int64(15-burst) || leased != int64(burst) {
		t.Errorf("backlog = %d queued, %d leased", queued, leased)
	}

	// Each event carries its metadata and comes back to the dispatcher.
	for i := 1; i <= burst; i++ {
		ede, ok := q.Data().(*et.EventDataElement)
		if !ok {
			t.Fatalf("event %d is missing", i)
		}
		ev := ede.Event
		if ev.Entity.ID != fmt.Sprint(i) || ev.Meta != i || ev.Dispatcher != d || ev.Session != sess {
			t.Errorf("event %d = %+v", i, ev)
		}
		if ev.Name != "FQDN: "+fmt.Sprintf("host%d.example.com", i) {
			t.Errorf("event %d is named %q", i, ev.Name)
		}
		if ede.Exit != d.cchan || ede.Ref != sess.pipelines[oam.FQDN] {
			t.Errorf("event %d does not return to the dispatcher's pipeline", i)
		}
	}

	// The next pump claims the rest.
	d.pumpOnce(oam.FQDN)
	if q.Len() != 15-burst {
		t.Errorf("the second pump queued %d events, want %d", q.Len(), 15-burst)
	}
}

func TestPumpOnceKeepsThePipelineUnderItsLimit(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	lim := limitsByAssetType(oam.FQDN)
	q := sess.queue(oam.FQDN)
	for q.Len() < lim.MaxQueued-3 {
		_ = q.Append(et.NewEventDataElement(&et.Event{}))
	}
	for i := 1; i <= 10; i++ {
		_ = d.DispatchEvent(&et.Event{Entity: fqdn(i), Session: sess})
	}

	d.pumpOnce(oam.FQDN)
	if q.Len() != lim.MaxQueued {
		t.Errorf("the pipeline holds %d events, want its limit of %d", q.Len(), lim.MaxQueued)
	}

	// A full pipeline takes nothing more.
	d.pumpOnce(oam.FQDN)
	if queued, _, _, _ := sess.backlog.Counts(oam.FQDN); queued != 7 {
		t.Errorf("%d entities left queued, want 7", queued)
	}
}

func TestPumpOnceReleasesWhatADrainingPipelineRefuses(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	for i := 1; i <= 3; i++ {
		_ = d.DispatchEvent(&et.Event{Entity: fqdn(i), Session: sess})
	}
	sess.queue(oam.FQDN).Drain()

	d.pumpOnce(oam.FQDN)
	if n := len(sess.backlog.released); n != 3 {
		t.Errorf("released %d entities, want 3", n)
	}
	if queued, leased, _, _ := sess.backlog.Counts(oam.FQDN); queued != 3 || leased != 0 {
		t.Errorf("backlog = %d queued, %d leased; the refused entities should be queued", queued, leased)
	}
}

func TestPumpOnceServesEverySession(t *testing.T) {
	a, b := newFakeSession(), newFakeSession()
	d := newTestDispatcher(a, b)

	_ = d.DispatchEvent(&et.Event{Entity: fqdn(1), Session: a})
	_ = d.DispatchEvent(&et.Event{Entity: fqdn(2), Session: b})

	d.pumpOnce(oam.FQDN)
	if a.queue(oam.FQDN).Len() != 1 || b.queue(oam.FQDN).Len() != 1 {
		t.Errorf("queued %d and %d events, want one per session",
			a.queue(oam.FQDN).Len(), b.queue(oam.FQDN).Len())
	}
}

// A wake for one type does not replace another's, and one type is pending
// once however often it is asked for.
func TestWakesForSeveralTypesAreAllKept(t *testing.T) {
	d := newTestDispatcher(newFakeSession())
	for _, atype := range []oam.AssetType{oam.FQDN, oam.Organization, oam.Netblock, oam.FQDN} {
		d.wakePump(atype)
	}

	<-d.wakes.signal
	got := d.wakes.take()
	slices.Sort(got)
	if want := []oam.AssetType{oam.FQDN, oam.Netblock, oam.Organization}; !slices.Equal(got, want) {
		t.Errorf("the pump was woken for %v, want %v", got, want)
	}
	if _, ok := woken(d); ok {
		t.Error("the types are still pending after the pump took them")
	}
}

// One wake fills the pipeline from the backlog, whatever the type's burst.
func TestPumpFillsThePipeline(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)
	for i := range 30 {
		org := &dbt.Entity{ID: fmt.Sprint(i), Asset: &oamorg.Organization{ID: fmt.Sprint(i), Name: "Example"}}
		if err := d.DispatchEvent(&et.Event{Entity: org, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}

	d.pump(oam.Organization)
	if n, limit := sess.queue(oam.Organization).Len(), limitsByAssetType(oam.Organization).MaxQueued; n != limit {
		t.Errorf("one wake queued %d events, want the limit of %d", n, limit)
	}
}

// A pipeline that refuses its events, as an ending session's does, ends the
// pump's rounds: what it releases would be claimed again without end.
func TestPumpStopsAtADrainingPipeline(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)
	_ = d.DispatchEvent(&et.Event{Entity: &dbt.Entity{ID: "1", Asset: &oamorg.Organization{ID: "1", Name: "Example"}},
		Session: sess})
	sess.queue(oam.Organization).Drain()

	d.pump(oam.Organization)
	if n := len(sess.backlog.released); n != 1 {
		t.Errorf("the refused event was released %d times, want once", n)
	}
}

// A type whose backlog could not be read is looked at again in a moment, not
// at the pump's next look at every backlog; one with nothing queued is not.
func TestPumpLooksAgainAfterAnError(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)
	_ = d.DispatchEvent(&et.Event{Entity: fqdn(1), Session: sess})
	_, _ = woken(d)

	sess.backlog.claimErr = errors.New("the database did not answer in time")
	d.pump(oam.FQDN)
	d.pump(oam.FQDN)
	select {
	case <-d.wakes.signal:
	case <-time.After(pumpRetry + 5*time.Second):
		t.Fatal("the pump was not woken again")
	}
	if types := d.wakes.take(); !slices.Equal(types, []oam.AssetType{oam.FQDN}) {
		t.Errorf("the pump was woken for %v", types)
	}

	again := func() bool {
		d.pump(oam.FQDN)
		d.wakes.Lock()
		defer d.wakes.Unlock()
		return d.wakes.later[oam.FQDN]
	}
	sess.backlog.claimErr = sessions.ErrNoEntitiesClaimed
	if again() {
		t.Error("the pump is to look again at a backlog with nothing queued")
	}
	sess.backlog.countsErr = errors.New("the database did not answer in time")
	if !again() {
		t.Error("the pump is not to look again after the counts could not be read")
	}
}

func TestCompletedEventsAreAckedAndWakeThePump(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)

	ent := fqdn(1)
	_ = d.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: "meta"})
	_, _ = woken(d)
	d.pumpOnce(oam.FQDN)

	ede := sess.queue(oam.FQDN).Data().(*et.EventDataElement)
	ede.Error = errors.New("a handler failed")
	d.completedCallback(ede)

	if len(sess.backlog.acked) != 1 || sess.backlog.acked[0] != ent.ID {
		t.Errorf("acked %v", sess.backlog.acked)
	}
	if _, err := d.meta.GetEntry(sess.id.String(), ent.ID); err == nil {
		t.Error("the metadata outlived the event")
	}
	if atype, ok := woken(d); !ok || atype != oam.FQDN {
		t.Errorf("the emptied pipeline did not wake the pump: %v, %t", atype, ok)
	}
}

func TestRemoveKilledSessionsDropsTheirMetadata(t *testing.T) {
	live, killed := newFakeSession(), newFakeSession()
	d := newTestDispatcher(live)

	_ = d.meta.InsertEntry(live.id.String(), "1", "kept")
	_ = d.meta.InsertEntry(killed.id.String(), "2", "dropped")

	d.removeKilledSessions()
	if _, err := d.meta.GetEntry(live.id.String(), "1"); err != nil {
		t.Errorf("the live session lost its metadata: %v", err)
	}
	if _, err := d.meta.GetEntry(killed.id.String(), "2"); err == nil {
		t.Error("the killed session kept its metadata")
	}
}

// Every finished event is acked, however many finish at once: more than the
// completion channel holds are handed back while the acks run.
func TestEveryCompletedEventIsAcked(t *testing.T) {
	sess := newFakeSession()
	d := newTestDispatcher(sess)
	go d.collectCompletedEvents()
	go d.processCompletedEvents()
	t.Cleanup(d.Shutdown)

	const n = 2500
	go func() {
		for i := 0; i < n; i++ {
			d.cchan <- et.NewEventDataElement(&et.Event{Entity: fqdn(i), Session: sess})
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		sess.backlog.mu.Lock()
		acked := len(sess.backlog.acked)
		sess.backlog.mu.Unlock()
		if acked == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d finished events were acked", acked, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
