// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
)

// An airport is found by its ICAO code, then by the others; one that is not
// found, or whose code two airports have, is stored without a position.
func TestAirportsAreFoundByTheirCodes(t *testing.T) {
	to := func(icao, iata, lid any) map[string]any {
		f := flown(at(t, "11-10 10:00"), at(t, "11-10 12:00"), "")
		f["destination"] = map[string]any{"code_icao": icao, "code_iata": iata, "code_lid": lid}
		return f
	}
	p, sess, _ := faSession(t, to("ZZA1", "ZQ1", nil), to(nil, "ZQ1", nil), to(nil, nil, "ZA3"), to(nil, nil, "ZA5"),
		to("ZZA9", nil, nil))
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)

	got := map[string]graph.AirportVisits{}
	for _, m := range records(t, sess, ent) {
		for _, a := range m.Airports {
			got[a.Code] = a
		}
	}
	want := map[string]graph.AirportVisits{
		"ZZA1": {Code: "ZZA1", Name: "First Example Airport", City: "Anytown", Lat: 43.1, Lon: -75.2, Arrivals: 2},
		"ZA3":  {Code: "ZA3", Name: "Example Field", City: "Smallville", Lat: 1.5, Lon: 2.5, Arrivals: 1},
		"ZA5":  {Code: "ZA5", Arrivals: 1},
		"ZZA9": {Code: "ZZA9", Arrivals: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("airports = %+v", got)
	}
}

// Without the airports' file the landings are stored with the codes alone.
func TestLandingsWithoutTheAirportsFile(t *testing.T) {
	p, sess, _ := faSession(t, flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA2"),
		flown(at(t, "11-10 10:00"), at(t, "11-10 12:00"), "ZZA1"))
	sess.Web().Down("davidmegginson.github.io")
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:1", "2026-10": "ZZA2:1"})
	for _, m := range records(t, sess, ent) {
		if a := m.Airports[0]; a.Name != "" || a.Lat != 0 || a.Lon != 0 {
			t.Errorf("airport = %+v", a)
		}
	}
	n := 0
	for _, r := range sess.Web().Requests() {
		if strings.Contains(r, "airports.csv") {
			n++
		}
	}
	if n != 1 || !marked(p, sess, ent) {
		t.Errorf("the airports were asked for %d times, marked %v", n, marked(p, sess, ent))
	}
}

// A session that ends does not wait for another's download of the airports.
func TestSessionEndsWhileTheAirportsAreDownloaded(t *testing.T) {
	p, sess, _ := faSession(t)
	p.downloading <- struct{}{} // another session's
	done := make(chan string, 1)
	go func() { done <- p.airportsFile(&et.Event{Session: sess}, slog.Attr{}) }()
	select {
	case path := <-done:
		t.Fatalf("got %q while another session downloads the airports", path)
	case <-time.After(50 * time.Millisecond):
	}

	sess.Kill()
	select {
	case path := <-done:
		if path != "" {
			t.Errorf("a session that ended got %q", path)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a session that ended still waits for the airports")
	}
}
