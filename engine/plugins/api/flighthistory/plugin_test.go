// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// Landings are counted in the month they were made in, whatever page and
// request they come in and whenever the flight left or was scheduled to.
func TestLandingsAreCountedInTheirMonth(t *testing.T) {
	p, sess, api := faSession(t,
		// the first and the last moment of November
		flown(at(t, "10-31 22:00"), at(t, "11-01 00:00"), "ZZA2"),
		flown(at(t, "11-30 22:00"), at(t, "11-30 23:59"), "ZZA2"),
		// left in one month and landed in the next
		flown(at(t, "09-30 23:00"), at(t, "10-01 02:00"), "ZZA2"),
		flown(at(t, "11-30 23:00"), at(t, "12-01 02:00"), "ZZA2"),
		// scheduled for November, but left early and landed in October
		with(flown(at(t, "10-31 22:30"), at(t, "10-31 23:30"), "ZZA2"), "scheduled_off", at(t, "11-01 00:30")),
	)
	api.flights = append(api.flights, manyFlights(t)...)
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)

	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:32 ZZA2:2", "2026-10": "ZZA2:2"})
	if !marked(p, sess, ent) {
		t.Error("the aircraft is not marked as asked, though every month was answered")
	}
	// five windows a month, two more pages and whether it is hidden
	if n := billed(sess); n != 13 {
		t.Errorf("made %d requests", n)
	}
	for _, m := range records(t, sess, ent) {
		if m.Source != "FlightAware" {
			t.Errorf("the source of %s is %q", m.Month, m.Source)
		}
	}
	if a := records(t, sess, ent); len(a) == 2 {
		i := slices.IndexFunc(a, func(m graph.VisitMonth) bool { return m.Month == "2026-11" })
		want := graph.AirportVisits{Code: "ZZA1", Name: "First Example Airport", City: "Anytown", Lat: 43.1, Lon: -75.2,
			Arrivals: 32}
		if a[i].Airports[0] != want {
			t.Errorf("airport = %+v", a[i].Airports[0])
		}
	}
}

// By default the six closed months before the current one are asked for, the
// latest first, and a month without a landing is stored as one.
func TestClosedMonthsAreAskedFor(t *testing.T) {
	p, sess, api := faSession(t)
	p.rules = loadRules()
	ent := aircraft(t, sess, "N0AC1")
	log := logs(sess)
	run(t, p, sess, ent)

	same(t, months(t, sess, ent), map[string]string{"2026-06": "", "2026-07": "", "2026-08": "", "2026-09": "",
		"2026-10": "", "2026-11": ""})
	for _, m := range records(t, sess, ent) {
		if m.Airports == nil {
			t.Errorf("%s has no list of airports, want an empty one", m.Month)
		}
	}
	if n := billed(sess); n != 31 || !strings.Contains(log.String(), "requests=31") {
		t.Errorf("made %d requests, and logged %s", n, log)
	}
	if first := api.asked[0].Get("start"); first != "2026-10-30T00:00:00Z" {
		t.Errorf("asked first from %s", first)
	}
	if slices.ContainsFunc(sess.Web().Requests(), func(r string) bool { return strings.Contains(r, "airports.csv") }) {
		t.Error("the airports were downloaded for no landing")
	}

	// nothing is missing, so nothing is asked, marked or not
	sess.Config().Transformations["identifier->flightaware"].TTL = 0
	run(t, p, sess, ent)
	if n := billed(sess); n != 31 {
		t.Errorf("made %d more requests for months that are stored", n-31)
	}
}

func TestStoredMonthsAreNotAskedForAgain(t *testing.T) {
	p, sess, api := faSession(t, flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA1"),
		flown(at(t, "11-10 10:00"), at(t, "11-10 12:00"), "ZZA1"))
	ent := aircraft(t, sess, "N0AC1")
	value, _ := graph.EncodeProperty(graph.VisitMonth{Month: "2026-11", Airports: []graph.AirportVisits{}})
	support.AddProperty(sess.Ctx(), sess, ent, graph.VisitsProperty, value, &et.Source{Name: "Example"})
	run(t, p, sess, ent)

	same(t, months(t, sess, ent), map[string]string{"2026-11": "", "2026-10": "ZZA1:1"})
	if len(api.asked) != 5 {
		t.Errorf("asked %d times, want October's five windows", len(api.asked))
	}
	for _, q := range api.asked {
		if q.Get("start") >= "2026-11-03" {
			t.Errorf("asked from %s, which only the stored month needs", q.Get("start"))
		}
	}
	if !marked(p, sess, ent) {
		t.Error("the aircraft is not marked as asked")
	}
}

// A month with a page that failed is not stored, not even in part; the other
// months are, and the next run asks for that month alone.
func TestFailedPageLeavesItsMonthOut(t *testing.T) {
	p, sess, api := faSession(t, flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA2"))
	for i := range 20 {
		off := at(t, "11-10 00:00").Add(time.Duration(i) * 2 * time.Hour)
		api.flights = append(api.flights, flown(off, off.Add(time.Hour), "ZZA1"))
	}
	api.status = func(r *http.Request) int {
		if r.URL.Query().Get("cursor") != "" {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	}
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-10": "ZZA2:1"})
	if marked(p, sess, ent) {
		t.Error("the aircraft is marked as asked with a month missing")
	}

	_, later, again := faSession(t, api.flights...)
	shareDB(sess, later)
	run(t, p, later, ent)
	same(t, months(t, later, ent), map[string]string{"2026-11": "ZZA1:20", "2026-10": "ZZA2:1"})
	if len(again.asked) != 6 || !marked(p, later, ent) {
		t.Errorf("asked %d times for the month that was missing, marked %v", len(again.asked), marked(p, later, ent))
	}
}

// An answer without a list of flights, and a next page that cannot be asked
// for, are failures: neither may be stored as a month without a landing.
func TestAnswersThatDoNotAddUpStoreNothing(t *testing.T) {
	for name, body := range map[string]string{
		"no flights": `{"links":null,"num_pages":1}`,
		"no cursor":  `{"links":{"next":"/history/flights/N0AC1"},"num_pages":1,"flights":[]}`,
		"same page":  `{"links":{"next":"/history/flights/N0AC1?cursor=again"},"num_pages":1,"flights":[]}`,
		"no JSON":    `<html>`,
	} {
		t.Run(name, func(t *testing.T) {
			p, sess, _ := faSession(t)
			sess.Web().Reply(history+"N0AC1", http.StatusOK, body)
			ent := aircraft(t, sess, "N0AC1")
			run(t, p, sess, ent)
			if got := months(t, sess, ent); len(got) != 0 || marked(p, sess, ent) {
				t.Errorf("months = %v, marked %v", got, marked(p, sess, ent))
			}
			if n := billed(sess); n > 5 {
				t.Errorf("made %d requests", n)
			}
		})
	}
}

// What the log says of an answer that cannot be read quotes nothing of it: a
// flight's times are not to be kept.
func TestUnreadableAnswersAreNotQuoted(t *testing.T) {
	p, sess, _ := faSession(t)
	sess.Web().Reply(history+"N0AC1", http.StatusOK, `{"links":null,"num_pages":1,"flights":[{"actual_on":"2026-10-07 at 09:41"}]}`)
	log := logs(sess)
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	if got := months(t, sess, ent); len(got) != 0 {
		t.Errorf("months = %v", got)
	}
	if out := log.String(); strings.Contains(out, "09:41") || !strings.Contains(out, "not in the form expected") {
		t.Errorf("the log says %s", out)
	}
}

// The limit is the session's, for every aircraft together, and is logged once.
func TestSessionRequestLimit(t *testing.T) {
	p, sess, _ := faSession(t)
	p.rules.MaxRequests = 8
	log := logs(sess)
	first := aircraft(t, sess, "N0AC1")
	run(t, p, sess, first)
	same(t, months(t, sess, first), map[string]string{"2026-11": ""})
	for _, registration := range []string{"N0AC2", "N0AC3"} {
		ent := aircraft(t, sess, registration)
		run(t, p, sess, ent)
		if len(months(t, sess, ent)) != 0 || marked(p, sess, ent) {
			t.Errorf("%s was stored or marked past the limit", registration)
		}
	}
	if n := billed(sess); n != 8 || marked(p, sess, first) {
		t.Errorf("made %d requests, marked %v", n, marked(p, sess, first))
	}
	if n := strings.Count(log.String(), "limit of requests to FlightAware is reached"); n != 1 {
		t.Errorf("the limit was logged %d times: %s", n, log)
	}

	// another session has a limit of its own
	_, other, _ := faSession(t)
	ent := aircraft(t, other, "N0AC2")
	run(t, p, other, ent)
	if n := billed(other); n != 8 {
		t.Errorf("made %d requests in another session", n)
	}
}

// A key that is refused is not tried again in the session.
func TestRefusedKeyStopsTheSession(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden} {
		p, sess, api := faSession(t)
		api.status = func(*http.Request) int { return code }
		log := logs(sess)
		for _, registration := range []string{"N0AC1", "N0AC2"} {
			ent := aircraft(t, sess, registration)
			run(t, p, sess, ent)
			if len(months(t, sess, ent)) != 0 || marked(p, sess, ent) {
				t.Errorf("%d: %s was stored or marked", code, registration)
			}
		}
		if n := billed(sess); n != 2 {
			t.Errorf("%d: made %d requests", code, n)
		}
		if n := strings.Count(log.String(), "refused the key"); n != 1 || strings.Contains(log.String(), "test-key") {
			t.Errorf("%d: logged %s", code, log)
		}
	}
}

// A 429 ends the questions about the aircraft and leaves it for the next run,
// but the next aircraft may be asked about.
func TestTooManyRequests(t *testing.T) {
	p, sess, api := faSession(t)
	api.status = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/N0AC1") {
			return http.StatusTooManyRequests
		}
		return http.StatusOK
	}
	first, second := aircraft(t, sess, "N0AC1"), aircraft(t, sess, "N0AC2")
	run(t, p, sess, first)
	if n := billed(sess); n != 2 || len(months(t, sess, first)) != 0 || marked(p, sess, first) {
		t.Errorf("made %d requests, marked %v", n, marked(p, sess, first))
	}
	run(t, p, sess, second)
	if len(months(t, sess, second)) != 2 {
		t.Error("the next aircraft was not asked about")
	}
}

type tripper func(*http.Request) (*http.Response, error)

func (f tripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A request the pacer did not send is not billed, so it is not counted.
func TestPutOffRequestsAreNotCounted(t *testing.T) {
	p, sess, _ := faSession(t)
	sess.Clients().General = &http.Client{Transport: tripper(func(*http.Request) (*http.Response, error) {
		return nil, &pacer.PutOff{Host: host, Reason: pacer.PutOffPaused, Until: today}
	})}
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	if b := p.budget(sess); b.requests != 0 || b.closed || marked(p, sess, ent) {
		t.Errorf("counted %d requests, closed %v", b.requests, b.closed)
	}
}

// Nothing is asked unless the configuration names the source and has a key,
// and nothing is asked about an Identifier that is no aircraft.
func TestOffByDefault(t *testing.T) {
	for name, change := range map[string]func(*config.Config){
		"no key":    func(c *config.Config) { c.DataSrcConfigs = nil },
		"not named": func(c *config.Config) { delete(c.Transformations, "identifier->flightaware") },
	} {
		p, sess, _ := faSession(t)
		change(sess.Config())
		run(t, p, sess, aircraft(t, sess, "N0AC1"))
		if got := sess.Web().Requests(); len(got) != 0 {
			t.Errorf("%s: requests %v", name, got)
		}
	}

	p, sess, _ := faSession(t)
	ent := sess.Asset(t, &oamgen.Identifier{UniqueID: "email:user@example.com", ID: "user@example.com",
		Type: oamgen.EmailAddress})
	support.AddSource(sess.Ctx(), sess, ent, &et.Source{Name: "Example", Confidence: 100})
	run(t, p, sess, ent)
	if got := sess.Web().Requests(); len(got) != 0 {
		t.Errorf("an email address was asked about: %v", got)
	}
}

// Only a flight that is known to have landed at an airport counts.
func TestFlightsThatAreNoLanding(t *testing.T) {
	off, on := at(t, "11-10 10:00"), at(t, "11-10 12:00")
	one := func() map[string]any { return flown(off, on, "ZZA2") }
	nowhere := map[string]any{"code": "L 43.10000 -75.20000", "code_icao": nil, "code_iata": nil, "code_lid": nil}
	p, sess, _ := faSession(t,
		with(one(), "cancelled", true),
		with(one(), "position_only", true),
		// the record of a diverted flight that names the airport it was meant
		// for, beside the one that says where it landed
		with(one(), "diverted", true),
		flown(off, on.Add(time.Hour), "ZZA1"),
		with(one(), "actual_on", nil),
		// the same time twice says that how the flight ended is not known
		with(one(), "actual_on", off),
		with(one(), "destination", nil),
		with(one(), "destination", nowhere),
	)
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:1", "2026-10": ""})
}

// An aircraft FlightAware hides or does not know is left alone, and marked as
// asked: later runs over the same database pay for nothing more.
func TestAircraftWithNothingToShowIsAskedAboutOnce(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*aeroAPI)
		want   int
	}{
		// a hidden aircraft has an empty history, which must not be stored as
		// months without a landing
		"hidden": {func(a *aeroAPI) { a.hidden = true }, 1},
		"not known": {func(a *aeroAPI) {
			a.status = func(*http.Request) int { return http.StatusNotFound }
		}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			p, first, _ := faSession(t)
			ent := aircraft(t, first, "N0AC1")
			n := 0
			for range 3 {
				_, sess, api := faSession(t, flown(at(t, "11-10 10:00"), at(t, "11-10 12:00"), "ZZA1"))
				shareDB(first, sess)
				c.change(api)
				run(t, p, sess, ent)
				n += billed(sess)
				if got := months(t, sess, ent); len(got) != 0 || !marked(p, sess, ent) {
					t.Fatalf("months = %v, marked %v", got, marked(p, sess, ent))
				}
			}
			if n != c.want {
				t.Errorf("three runs made %d requests, want %d", n, c.want)
			}
		})
	}
}

// Flights that are marked as hidden, of an aircraft that is not, are not
// counted as no landing: their month is not stored, and the aircraft is left
// alone as a hidden one is. The month stored before it stays.
func TestHiddenFlightsAreNotAnEmptyMonth(t *testing.T) {
	p, sess, api := faSession(t, flown(at(t, "11-10 10:00"), at(t, "11-10 12:00"), "ZZA1"),
		with(with(flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA2"), "blocked", true), "destination", nil))
	ent := aircraft(t, sess, "N0AC1")
	for range 2 {
		run(t, p, sess, ent)
		same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:1"})
		// November's five windows, and October's up to the one with the flight
		if len(api.asked) != 7 || !marked(p, sess, ent) {
			t.Errorf("asked for flights %d times, marked %v", len(api.asked), marked(p, sess, ent))
		}
	}
}

// A repository that cannot be read says nothing of what is stored, and asking
// anyway could pay for it again.
func TestNothingIsAskedWhenTheStoredMonthsCannotBeRead(t *testing.T) {
	p, sess, _ := faSession(t)
	run(t, p, sess, &dbt.Entity{ID: "999999", Asset: &oamgen.Identifier{
		UniqueID: graph.AircraftIdentifier + ":N0AC1", ID: "N0AC1", Type: graph.AircraftIdentifier}})
	if got := sess.Web().Requests(); len(got) != 0 {
		t.Errorf("requests %v", got)
	}
}

// The answers are read into a fixed set of fields: none for a position, a
// track, a route, a height, a speed or a call sign.
func TestAnswerFieldsAreOnlyTheOnesNeeded(t *testing.T) {
	var names []string
	var walk func(reflect.Type)
	walk = func(rt reflect.Type) {
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice:
			walk(rt.Elem())
		case reflect.Struct:
			if rt == reflect.TypeFor[time.Time]() {
				return
			}
			for i := range rt.NumField() {
				names = append(names, rt.Field(i).Tag.Get("json"))
				walk(rt.Field(i).Type)
			}
		}
	}
	walk(reflect.TypeFor[flightsAnswer]())
	slices.Sort(names)
	want := []string{"actual_off", "actual_on", "blocked", "cancelled", "code_iata", "code_icao", "code_lid",
		"destination", "diverted", "flights", "links", "next", "position_only"}
	if !slices.Equal(names, want) {
		t.Errorf("fields = %v", names)
	}
}

func TestStoppedKeepsItsReason(t *testing.T) {
	reason := errors.New("an example reason")
	if err := error(stopped{reason}); !errors.Is(err, reason) || err.Error() != reason.Error() {
		t.Errorf("error = %v", err)
	}
}
