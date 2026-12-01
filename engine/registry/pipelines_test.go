// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// TestExcludeDisablesSource locks the central opt-out: a data source is skipped
// for every collector when it is in an `all` transformation's exclude list,
// matched by the plugin's name — so any collector can be opted out by name
// without per-plugin code.
func TestExcludeDisablesSource(t *testing.T) {
	cfg := &config.Config{Transformations: map[string]*config.Transformation{
		"organization->all": {From: "organization", To: "all", Exclude: []string{"USAspending", "NIH-RePORTER"}},
		"organization->ted": {From: "organization", To: "ted"},
	}}

	tfs := transformationsByType(cfg, "Organization")
	if len(tfs) != 2 {
		t.Fatalf("transformationsByType = %d, want 2", len(tfs))
	}

	// An excluded source is disabled; others are not.
	if !allExcludesPlugin(tfs, "USAspending") || !allExcludesPlugin(tfs, "nih-reporter") {
		t.Error("excluded sources must be reported as excluded (case-insensitively)")
	}
	if allExcludesPlugin(tfs, "SEC-EDGAR") {
		t.Error("a source not in the exclude list must not be excluded")
	}

	// An explicitly named source is allowed.
	if !tosContainPlugin(tfs, "TED") {
		t.Error("an explicitly listed source must be allowed")
	}

	// A type with no transformation yields none, so its handlers do not run.
	if len(transformationsByType(cfg, "FQDN")) != 0 {
		t.Error("unexpected transformations for a type with none configured")
	}
}

// TestActiveFalseDisablesHandler: a FROM->PLUGIN transformation with active:
// false turns that plugin's handler off for the FROM type only.
func TestActiveFalseDisablesHandler(t *testing.T) {
	off, on := false, true
	cfg := &config.Config{Transformations: map[string]*config.Transformation{
		"service->all":     {From: "service", To: "all"},
		"service->crawler": {From: "service", To: "crawler", Active: &off},
		"service->robots":  {From: "service", To: "robots", Active: &on},
		"fqdn->all":        {From: "fqdn", To: "all"},
	}}

	if !pluginInactive(transformationsByType(cfg, "Service"), "Crawler") {
		t.Error("Service->Crawler active: false did not turn the crawler off")
	}
	if pluginInactive(transformationsByType(cfg, "Service"), "Robots") ||
		pluginInactive(transformationsByType(cfg, "Service"), "HTTP-Probes") {
		t.Error("a plugin left active, or not named, was turned off")
	}
	if pluginInactive(transformationsByType(cfg, "FQDN"), "Crawler") {
		t.Error("active: false on Service turned the plugin off for FQDN")
	}
}

type fakePlugin struct{ name string }

func (p *fakePlugin) Name() string { return p.name }

func (p *fakePlugin) Start(et.Registry) error { return nil }

func (p *fakePlugin) Stop() {}

// concurrency counts how many calls run at once.
type concurrency struct {
	sync.Mutex
	now, most int
	calls     atomic.Int64
}

func (c *concurrency) handler(d time.Duration, err error) func(*et.Event) error {
	return func(*et.Event) error {
		c.calls.Add(1)
		c.Lock()
		c.now++
		c.most = max(c.most, c.now)
		c.Unlock()

		time.Sleep(d)

		c.Lock()
		c.now--
		c.Unlock()
		return err
	}
}

func runEvents(t *testing.T, r *registry, sess *plugintest.Session, n int) ([]*et.EventDataElement, time.Duration) {
	t.Helper()
	return runBuiltEvents(t, r.BuildAssetPipeline, sess, n)
}

// runBuiltEvents passes n address events through the IP address pipeline
// that build makes, and returns them as they left it.
func runBuiltEvents(t *testing.T, build func(context.Context, oam.AssetType) (*et.AssetPipeline, error),
	sess *plugintest.Session, n int) ([]*et.EventDataElement, time.Duration) {
	t.Helper()
	// these tests are of the pipeline, not the expansion policy (gate_test.go),
	// so the addresses, which stand nowhere in this session, reach every handler
	sess.Config().DefaultTransformations = &config.Transformation{Reach: config.ReachAny}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ap, err := build(ctx, oam.IPAddress)
	if err != nil {
		t.Fatalf("the pipeline was not built: %v", err)
	}

	exit := make(chan *et.EventDataElement, n)
	start := time.Now()
	for i := range n {
		ip := &oamnet.IPAddress{Address: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Type: "IPv4"}
		ede := et.NewEventDataElement(&et.Event{Name: ip.Key(), Entity: sess.Asset(t, ip), Session: sess})
		ede.Exit = exit
		if err := ap.Queue.Append(ede); err != nil {
			t.Fatalf("an event was not queued: %v", err)
		}
	}

	var out []*et.EventDataElement
	for range n {
		select {
		case ede := <-exit:
			out = append(out, ede)
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d events left the pipeline", len(out), n)
		}
	}

	return out, time.Since(start)
}

// Handlers sharing a position used to take one event at a time, so every
// address waited for the slowest probe of the address before it.
func TestSharedPositionHandlesEventsConcurrently(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)

	r := NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil))).(*registry)
	var a, b concurrency
	for _, h := range []*et.Handler{
		{Plugin: &fakePlugin{"SSH-Probes"}, Name: "SSH-Probes-IPAddress-Interrogation", Position: 43,
			MaxInstances: 8, Transforms: []string{string(oam.Service)}, EventType: oam.IPAddress,
			Callback: a.handler(100*time.Millisecond, nil)},
		{Plugin: &fakePlugin{"Banner-Probes"}, Name: "Banner-Probes-IPAddress-Interrogation", Position: 43,
			MaxInstances: 4, Transforms: []string{string(oam.Service)}, EventType: oam.IPAddress,
			Callback: b.handler(100*time.Millisecond, errors.New("no greeting"))},
	} {
		if err := r.RegisterHandler(h); err != nil {
			t.Fatalf("the handler was not registered: %v", err)
		}
	}

	out, took := runEvents(t, r, sess, 16)
	if a.calls.Load() != 16 || b.calls.Load() != 16 {
		t.Fatalf("each handler should see every event: %d and %d calls", a.calls.Load(), b.calls.Load())
	}
	// four at a time, the fewer of the two handlers' instances
	if b.most != 4 || a.most != 4 {
		t.Errorf("the stage ran %d and %d events at once, expected 4", a.most, b.most)
	}
	if took > 1200*time.Millisecond {
		t.Errorf("16 events of 100ms, four at a time, took %v", took)
	}
	for _, ede := range out {
		if ede.Error == nil || !strings.Contains(ede.Error.Error(), "no greeting") {
			t.Errorf("a handler's error was not kept on the event: %v", ede.Error)
		}
	}
}

func TestSingleInstanceHandlerKeepsStageSerial(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)

	r := NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil))).(*registry)
	var a, b concurrency
	for _, h := range []*et.Handler{
		{Plugin: &fakePlugin{"A"}, Name: "A-Handler", Position: 5, MaxInstances: 16,
			Transforms: []string{
				string(oam.Service),
			}, EventType: oam.IPAddress, Callback: a.handler(10*time.Millisecond, nil)},
		{Plugin: &fakePlugin{"B"}, Name: "B-Handler", Position: 5,
			Transforms: []string{
				string(oam.Service),
			}, EventType: oam.IPAddress, Callback: b.handler(10*time.Millisecond, nil)},
	} {
		if err := r.RegisterHandler(h); err != nil {
			t.Fatalf("the handler was not registered: %v", err)
		}
	}

	out, _ := runEvents(t, r, sess, 6)
	if a.most != 1 || b.most != 1 {
		t.Errorf("a handler allowing one instance ran beside itself: %d, %d at once", a.most, b.most)
	}
	for _, ede := range out {
		if ede.Error != nil {
			t.Errorf("an event picked up an error: %v", ede.Error)
		}
	}
}

// A finished event is handed back even when the dispatcher's channel is
// full: the send waits for room, and gives up only when the pipeline stops.
func TestSendElementOnExitWaitsForRoom(t *testing.T) {
	exit := make(chan *et.EventDataElement, 1)
	first := &et.EventDataElement{Exit: exit}
	second := &et.EventDataElement{Exit: exit}
	sendElementOnExit(context.Background(), first)

	sent := make(chan struct{})
	go func() {
		sendElementOnExit(context.Background(), second)
		close(sent)
	}()
	select {
	case <-sent:
		t.Fatal("the send did not wait for room")
	case <-time.After(50 * time.Millisecond):
	}

	if got := <-exit; got != first {
		t.Fatal("the first event was not handed back first")
	}
	<-sent
	if got := <-exit; got != second {
		t.Fatal("the second event was dropped")
	}

	ctx, cancel := context.WithCancel(context.Background())
	exit <- first
	done := make(chan struct{})
	go func() {
		sendElementOnExit(ctx, second)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the send did not give up when the pipeline stopped")
	}
}
