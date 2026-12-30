// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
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
