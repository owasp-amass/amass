// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/time/rate"
)

const (
	host     = "aeroapi.flightaware.com"
	history  = "GET " + host + "/aeroapi/history/flights/"
	blocked  = "GET " + host + "/aeroapi/aircraft/"
	airports = "GET davidmegginson.github.io/ourairports-data/airports.csv"
)

// airportRows are made-up airports in the columns of OurAirports. ZA5 is the
// local code of two of them.
const airportRows = `"id","ident","type","name","latitude_deg","longitude_deg","municipality","icao_code","iata_code","gps_code","local_code"
1,"ZZA1","small_airport","First Example Airport",43.1,-75.2,"Anytown","ZZA1","ZQ1","ZZA1","ZQ1"
2,"ZZA2","small_airport","Second ""Example"" Airport",-10.5,20.25,"Otherville","ZZA2",,"ZZA2","ZA2"
3,"ZA3","small_airport","Example Field",1.5,2.5,"Smallville",,,"ZA3","ZA3"
4,"ZZ-0004","small_airport","One Example Strip",3,4,"Here",,,,"ZA5"
5,"ZZ-0005","small_airport","Other Example Strip",5,6,"There",,,,"ZA5"
`

// today is when the tests run: November 2026 is the latest closed month.
var today = time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)

// at reads a time of 2026 written as "11-30 23:15".
func at(t *testing.T, s string) time.Time {
	t.Helper()
	out, err := time.Parse("2006-01-02 15:04", "2026-"+s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// flown is a made-up flight that left as scheduled and landed at the airport,
// with fields the plugin must not read.
func flown(off, on time.Time, icao string) map[string]any {
	return map[string]any{
		"ident": "XXX123", "fa_flight_id": "N0AC1-1-example-0001", "registration": "N0AC1",
		"blocked": false, "cancelled": false, "diverted": false, "position_only": false,
		"scheduled_out": nil, "scheduled_off": off, "actual_off": off, "actual_on": on,
		"route": "ZZROUTE", "filed_altitude": 410, "filed_airspeed": 480,
		"destination": map[string]any{"code": icao, "code_icao": icao, "code_iata": nil, "code_lid": nil,
			"name": "Provider Name"},
	}
}

// with returns the flight with a field changed.
func with(f map[string]any, field string, v any) map[string]any {
	f[field] = v
	return f
}

// aeroAPI answers as AeroAPI's specification says: flights by their scheduled
// departure, start included and end not, at most seven days and nothing in
// the future, 15 to a page.
type aeroAPI struct {
	t       *testing.T
	flights []map[string]any
	hidden  bool
	// status, when set, may answer a request for flights with an error
	status func(r *http.Request) int
	asked  []url.Values
}

func (a *aeroAPI) serveHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.asked = append(a.asked, q)
	if r.Header.Get("x-apikey") != "test-key" || q.Get("ident_type") != "registration" || q.Get("max_pages") != "1" {
		a.t.Errorf("asked %v with the headers %v", q, r.Header)
	}
	if a.status != nil {
		if code := a.status(r); code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"title":"Error","reason":"ERROR","detail":"an example error","status":%d}`, code)
			return
		}
	}
	start, err1 := time.Parse(time.RFC3339, q.Get("start"))
	end, err2 := time.Parse(time.RFC3339, q.Get("end"))
	if err1 != nil || err2 != nil || !start.Before(end) || end.Sub(start) > 7*24*time.Hour || end.After(today) {
		a.t.Errorf("asked from %s to %s, which the API refuses", q.Get("start"), q.Get("end"))
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if end.After(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)) {
		a.t.Errorf("asked about the current month: from %s to %s", q.Get("start"), q.Get("end"))
	}

	found := []map[string]any{}
	for _, f := range a.flights {
		if off := f["scheduled_off"].(time.Time); !off.Before(start) && off.Before(end) {
			found = append(found, f)
		}
	}
	from, _ := strconv.Atoi(q.Get("cursor"))
	to := min(from+15, len(found))
	answer := map[string]any{"flights": found[from:to], "num_pages": 1, "links": nil}
	if to < len(found) {
		q.Set("cursor", strconv.Itoa(to))
		answer["links"] = map[string]any{"next": strings.TrimPrefix(r.URL.Path, "/aeroapi") + "?" + q.Encode()}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// faSession returns the plugin, with a fixed date, and a session that names it
// and has a key, whose web is the AeroAPI and OurAirports.
func faSession(t *testing.T, flights ...map[string]any) (*plugin, *plugintest.Session, *aeroAPI) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	sess.Config().Transformations["identifier->flightaware"] = &config.Transformation{From: "identifier",
		To: "flightaware", TTL: 1440, Confidence: 100}
	sess.APIKeys("FlightAware", "test-key")

	api := &aeroAPI{t: t, flights: flights}
	sess.Web().Handle(history+"{ident}", api.serveHistory)
	sess.Web().Handle(blocked+"{ident}/blocked", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"blocked":%t}`, api.hidden)
	})
	sess.Web().Reply(airports, http.StatusOK, airportRows)

	p := NewFlightAware().(*plugin)
	p.dir = t.TempDir()
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p.now = func() time.Time { return today }
	p.rules.MonthsBack = 2
	return p, sess, api
}

// aircraft stores a registration as the source of aircraft does.
func aircraft(t *testing.T, sess *plugintest.Session, registration string) *dbt.Entity {
	t.Helper()
	ent := sess.Asset(t, &oamgen.Identifier{UniqueID: graph.AircraftIdentifier + ":" + registration,
		ID: registration, Type: graph.AircraftIdentifier})
	support.AddSource(sess.Ctx(), sess, ent, &et.Source{Name: "Example-Registry", Confidence: 100})
	return ent
}

// run gives the plugin the entity, and checks that no event came of it.
func run(t *testing.T, p *plugin, sess *plugintest.Session, ent *dbt.Entity) {
	t.Helper()
	d := &plugintest.Dispatcher{}
	if err := p.check(&et.Event{Name: "aircraft", Entity: ent, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	if len(d.Events()) != 0 || len(sess.Enqueued()) != 0 {
		t.Errorf("events came of an aircraft: %v, %v", d.Names(), sess.Enqueued())
	}
}

// months returns the stored months, each as "ZZA1:2 ZZA2:1".
func months(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range records(t, sess, ent) {
		var parts []string
		for _, a := range m.Airports {
			parts = append(parts, fmt.Sprintf("%s:%d", a.Code, a.Arrivals))
		}
		out[m.Month] = strings.Join(parts, " ")
	}
	return out
}

func records(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []graph.VisitMonth {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var out []graph.VisitMonth
	for _, tag := range tags {
		if sp, ok := tag.Property.(*oamgen.SimpleProperty); ok && sp.PropertyName == graph.VisitsProperty {
			var m graph.VisitMonth
			if err := json.Unmarshal([]byte(sp.PropertyValue), &m); err != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		}
	}
	return out
}

func marked(p *plugin, sess *plugintest.Session, ent *dbt.Entity) bool {
	return support.AssetMonitoredWithinTTL(sess, ent, p.source, time.Now().Add(-time.Hour))
}

// billed returns how many requests AeroAPI got.
func billed(sess *plugintest.Session) int {
	n := 0
	for _, r := range sess.Web().Requests() {
		if strings.Contains(r, host) {
			n++
		}
	}
	return n
}

// logs collects what the session logs.
func logs(sess *plugintest.Session) *bytes.Buffer {
	var b bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&b, nil)))
	return &b
}

func same(t *testing.T, got, want map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("months = %v, want %v", got, want)
	}
}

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

// putOff makes the pacer put off, unsent, the requests that when chooses.
func putOff(sess *plugintest.Session, when func(*http.Request) bool) {
	web := sess.Web()
	sess.Clients().General = &http.Client{Transport: tripper(func(r *http.Request) (*http.Response, error) {
		if when(r) {
			return nil, &pacer.PutOff{Host: host, Reason: pacer.PutOffSlowed, Until: today}
		}
		return web.RoundTrip(r)
	})}
}

// manyFlights are 32 flights in three days, which take three pages.
func manyFlights(t *testing.T) []map[string]any {
	var out []map[string]any
	for i := range 32 {
		off := at(t, "11-10 00:00").Add(time.Duration(i) * 2 * time.Hour)
		out = append(out, flown(off, off.Add(time.Hour), "ZZA1"))
	}
	return out
}

// A lookup that is put off, between two windows or two pages, goes on where it
// stopped when the engine calls the handler again: no request is made twice.
func TestPutOffLookupGoesOnWhereItStopped(t *testing.T) {
	p, sess, _ := faSession(t, append(manyFlights(t), flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA2"))...)
	tries, off := 0, 0
	putOff(sess, func(*http.Request) bool {
		if tries++; tries%4 != 0 {
			return false
		}
		off++
		return true
	})
	ent := aircraft(t, sess, "N0AC1")
	for calls := 0; !marked(p, sess, ent); calls++ {
		if calls == 10 {
			t.Fatal("the lookup does not come to an end")
		}
		run(t, p, sess, ent)
	}

	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:32", "2026-10": "ZZA2:1"})
	if n := billed(sess); n != 13 || off < 3 || p.budget(sess).requests != 13 {
		t.Errorf("made %d requests after %d put off, and counted %d", n, off, p.budget(sess).requests)
	}
	seen := map[string]bool{}
	for _, r := range sess.Web().Requests() {
		if seen[r] {
			t.Errorf("asked twice: %s", r)
		}
		seen[r] = true
	}
	if n := len(p.budget(sess).aircraft); n != 0 {
		t.Errorf("the answers of %d aircraft are kept though every month is stored", n)
	}
}

// A next page that can no longer be asked for makes its window start over,
// counting no landing twice.
func TestOldCursorStartsTheWindowOver(t *testing.T) {
	p, sess, _ := faSession(t, manyFlights(t)...)
	once := false
	putOff(sess, func(r *http.Request) bool {
		if once || r.URL.Query().Get("cursor") == "" {
			return false
		}
		once = true
		return true
	})
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	p.now = func() time.Time { return today.Add(10 * time.Minute) }
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:32", "2026-10": ""})
	if n := billed(sess); n != 14 {
		t.Errorf("made %d requests, want the window's first page twice and the others once", n)
	}
}

// brokenDB does not store a month while broken is set.
type brokenDB struct {
	repository.Repository
	broken bool
}

func (b *brokenDB) CreateEntityProperty(ctx context.Context, ent *dbt.Entity, p oam.Property) (*dbt.EntityTag, error) {
	if b.broken && p.Name() == graph.VisitsProperty {
		return nil, errors.New("an example failure")
	}
	return b.Repository.CreateEntityProperty(ctx, ent, p)
}

// A month that was answered but could not be stored is not paid for again in
// the session.
func TestAnswersOutliveAFailedWrite(t *testing.T) {
	p, sess, _ := faSession(t)
	db := &brokenDB{broken: true}
	sess.WrapDB(func(r repository.Repository) repository.Repository {
		db.Repository = r
		return db
	})
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	if len(months(t, sess, ent)) != 0 || marked(p, sess, ent) {
		t.Error("a month that was not stored counts as asked")
	}
	db.broken = false
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "", "2026-10": ""})
	if n := billed(sess); n != 11 {
		t.Errorf("made %d requests", n)
	}
}

// shareDB gives a session the database of the first.
func shareDB(first, sess *plugintest.Session) {
	sess.WrapDB(func(repository.Repository) repository.Repository { return first.DB() })
}

// lookups returns how many lookups have or wait for the aircraft's turn.
func lookups(p *plugin, registration string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.turns[registration]; t != nil {
		return t.lookups
	}
	return 0
}

// waitFor waits up to a second for ok, and reports whether it came true.
func waitFor(ok func() bool) bool {
	for range 200 {
		if ok() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ok()
}

// atOnce has two sessions ask about the aircraft at the same time: the second
// begins when the first has made a request, which is answered once the second
// waits, or after a second when it does not.
func atOnce(t *testing.T, p *plugin, first, second *plugintest.Session, ent1, ent2 *dbt.Entity) {
	t.Helper()
	began := make(chan struct{})
	var once sync.Once
	putOff(first, func(*http.Request) bool {
		once.Do(func() {
			close(began)
			waitFor(func() bool { return lookups(p, "N0AC1") == 2 })
		})
		return false
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-began
		run(t, p, second, ent2)
	}()
	run(t, p, first, ent1)
	<-done
	if n := lookups(p, "N0AC1"); n != 0 {
		t.Errorf("%d lookups still have a turn", n)
	}
}

// Two sessions of one database that ask about an aircraft at once pay for it
// once: the second waits, and finds the months the first stored.
func TestSessionsTakeTurns(t *testing.T) {
	p, first, _ := faSession(t)
	_, second, _ := faSession(t)
	shareDB(first, second)
	ent := aircraft(t, first, "N0AC1")
	atOnce(t, p, first, second, ent, ent)
	if a, b := billed(first), billed(second); a != 11 || b != 0 {
		t.Errorf("made %d and %d requests, want 11 in all", a, b)
	}
	same(t, months(t, first, ent), map[string]string{"2026-11": "", "2026-10": ""})
}

// A session with another database does not have what the first one stored, so
// it asks for itself.
func TestSessionsWithTheirOwnDatabases(t *testing.T) {
	p, first, _ := faSession(t)
	_, second, _ := faSession(t)
	ent1, ent2 := aircraft(t, first, "N0AC1"), aircraft(t, second, "N0AC1")
	atOnce(t, p, first, second, ent1, ent2)
	if a, b := billed(first), billed(second); a != 11 || b != 11 {
		t.Errorf("made %d and %d requests, want 11 each", a, b)
	}
	for sess, ent := range map[*plugintest.Session]*dbt.Entity{first: ent1, second: ent2} {
		same(t, months(t, sess, ent), map[string]string{"2026-11": "", "2026-10": ""})
	}
}

// A lookup that waits for its turn stops waiting when its session ends, and
// what is kept of a session goes with it.
func TestSessionEndsWhileWaiting(t *testing.T) {
	p, sess, _ := faSession(t)
	ent := aircraft(t, sess, "N0AC1")
	putOff(sess, func(r *http.Request) bool { return r.URL.Query().Get("start") != "" })
	run(t, p, sess, ent)
	if len(p.budget(sess).aircraft) != 1 {
		t.Error("the answer that was paid for is not kept")
	}

	end, _ := p.turn(context.Background(), "N0AC1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(t, p, sess, ent)
	}()
	if !waitFor(func() bool { return lookups(p, "N0AC1") == 2 }) {
		t.Error("the lookup does not wait for its turn")
	}
	sess.Kill()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup still waits after its session ended")
	}
	end()
	if n := billed(sess); n != 1 || lookups(p, "N0AC1") != 0 {
		t.Errorf("made %d requests, and %d lookups still have a turn", n, lookups(p, "N0AC1"))
	}
	if !waitFor(func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.budgets) == 0 }) {
		t.Error("the session's answers are kept after its end")
	}
}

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
