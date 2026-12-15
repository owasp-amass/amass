// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"context"
	"log/slog"
	"strings"
	"testing"
)

// The tally counts what became of each plugin's events, and logs a line for
// them all, one per plugin that did more than run or skip, and one per host
// that put requests off.
func TestEventTally(t *testing.T) {
	tally := &EventTally{}
	ctx := WithEventTally(context.Background(), tally)
	if EventTallyFrom(ctx) != tally || EventTallyFrom(context.Background()) != nil {
		t.Fatal("the tally is not carried in the context")
	}

	for _, n := range []struct {
		plugin string
		what   int
	}{{"DNS", EventRan}, {"DNS", EventRan}, {"DNS", EventSkipped}, {"HackerTarget", EventPutOff},
		{"HackerTarget", EventRetried}, {"HackerTarget", EventGaveUp}, {"Crawler", EventHeld},
		{"Crawler", EventEnded}, {"WHOIS", EventFailed}, {"WHOIS", EventParked}} {
		tally.Note(n.plugin, n.what)
	}
	tally.PutOffAt("api.hackertarget.example")
	tally.PutOffAt("api.hackertarget.example")

	c := tally.Counts()
	if c["DNS"] != (HandlerTally{Ran: 2, Skipped: 1}) ||
		c["HackerTarget"] != (HandlerTally{PutOff: 1, Retried: 1, GaveUp: 1}) ||
		c["Crawler"] != (HandlerTally{Held: 1, Ended: 1}) || c["WHOIS"] != (HandlerTally{Failed: 1, Parked: 1}) {
		t.Fatalf("counts %+v", c)
	}
	if tally.PutOffs()["api.hackertarget.example"] != 2 {
		t.Errorf("put off %v", tally.PutOffs())
	}

	var buf strings.Builder
	tally.Log(slog.New(slog.NewTextHandler(&buf, nil)), "event outcomes")
	out := buf.String()
	for _, want := range []string{"msg=\"event outcomes\" ran=2 failed=1 skipped=1 held=1 parked=1 put_off=1 retried=1 gave_up=1 ended=1",
		"plugin=HackerTarget put_off=1 retried=1 gave_up=1", "plugin=Crawler held=1 ended=1",
		"source=api.hackertarget.example requests=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "plugin=DNS") {
		t.Errorf("a plugin that only ran and skipped was logged on its own:\n%s", out)
	}

	// a nil tally counts nothing and logs nothing
	var none *EventTally
	none.Note("DNS", EventRan)
	none.PutOffAt("x")
	none.Log(slog.New(slog.NewTextHandler(&buf, nil)), "nothing")
	if len(none.Counts()) != 0 || strings.Contains(buf.String(), "nothing") {
		t.Error("a nil tally counted or logged")
	}
}

// Past maxTallyPlugins plugins, the rest are counted together.
func TestEventTallyIsBounded(t *testing.T) {
	tally := &EventTally{}
	for i := range maxTallyPlugins + 10 {
		tally.Note(strings.Repeat("p", i+1), EventRan)
	}
	c := tally.Counts()
	if len(c) > maxTallyPlugins+1 || c["other"].Ran != 10 {
		t.Errorf("%d plugins, other %+v", len(c), c["other"])
	}
}
