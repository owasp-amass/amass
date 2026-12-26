// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/dispatcher"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/aircraftregistry"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/edgar"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/flighthistory"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v5/engine/registry"
	"github.com/owasp-amass/amass/v5/engine/sessions"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// aircraftConfig loads the configuration file Amass ships, with the two
// aircraft sources switched on by removing the comment marks, as a user would.
func aircraftConfig(t *testing.T) *config.Config {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "resources", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, key := range []string{"Identifier->FlightAware:", "Organization->FAA-Aircraft-Registry:"} {
		if !strings.Contains(text, "\n  # "+key+"\n  #   ttl: 43200") {
			t.Fatalf("the configuration file does not offer %s", key)
		}
		text = strings.Replace(text, "\n  # "+key+"\n  #   ttl:", "\n  "+key+"\n    ttl:", 1)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.NewConfig()
	if err := cfg.LoadSettings(path); err != nil {
		t.Fatal(err)
	}
	cfg.Dir = t.TempDir()
	cfg.Resolvers = []string{"192.0.2.53"}
	cfg.AddDomains("example.com")
	return cfg
}

// faaZip is the FAA's download with a jet of Acme Holdings, one of a private
// owner and one of a company with a person's name.
func faaZip(t *testing.T) string {
	t.Helper()
	master := "N-NUMBER,MFR MDL CODE,YEAR MFR,TYPE REGISTRANT,NAME,CERT ISSUE DATE,TYPE AIRCRAFT,TYPE ENGINE," +
		"STATUS CODE,FRACT OWNER,EXPIRATION DATE,\r\n" +
		"0AC1 ,9990001,2015,3,ACME HOLDINGS INC          ,20160309,5,5 ,V , ,20991231,\r\n" +
		"0PR1 ,9990001,2015,1,DOE JANE                   ,20160309,5,5 ,V , ,20991231,\r\n" +
		"0PR2 ,9990001,2015,7,JANE DOE LLC               ,20160309,5,5 ,V , ,20991231,\r\n"
	models := "CODE,MFR,MODEL,BUILD-CERT-IND,NO-SEATS,\r\n9990001,ACME JETS,SWIFT 200,0,012,\r\n"

	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, body := range map[string]string{"MASTER.txt": master, "ACFTREF.txt": models} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// aircraftWeb serves what the three sources ask for. The jet lands at home on
// the 10th of every month, and at Bentonville's airport twice in the last
// month that is over.
func aircraftWeb(t *testing.T, web *plugintest.Web, now time.Time) {
	t.Helper()
	month := time.Date(now.Year(), now.Month(), 1, 12, 0, 0, 0, time.UTC)
	type landing struct {
		on   time.Time
		icao string
	}
	var landings []landing
	for back := 0; back <= 12; back++ {
		landings = append(landings, landing{month.AddDate(0, -back, 9), "ZZA1"})
	}
	last := month.AddDate(0, -1, 0)
	landings = append(landings, landing{last.AddDate(0, 0, 4), "KVBT"}, landing{last.AddDate(0, 0, 18), "KVBT"})

	web.Reply("GET registry.faa.gov/database/ReleasableAircraft.zip", http.StatusOK, faaZip(t))
	web.Reply("GET davidmegginson.github.io/ourairports-data/airports.csv", http.StatusOK,
		"id,ident,type,name,latitude_deg,longitude_deg,municipality,icao_code,iata_code,gps_code,local_code\n"+
			"1,ZZA1,small_airport,Example Field,43.1,-75.2,Utica,ZZA1,,ZZA1,\n"+
			"2,KVBT,small_airport,Example Municipal,36.3,-94.2,Bentonville,KVBT,,KVBT,VBT\n")
	web.Reply("GET aeroapi.flightaware.com/aeroapi/aircraft/N0AC1/blocked", http.StatusOK, `{"blocked":false}`)
	web.Handle("GET aeroapi.flightaware.com/aeroapi/history/flights/N0AC1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		start, _ := time.Parse(time.RFC3339, r.URL.Query().Get("start"))
		end, _ := time.Parse(time.RFC3339, r.URL.Query().Get("end"))
		flights := []map[string]any{}
		for _, l := range landings {
			// flights are selected by their departure, two hours before
			if off := l.on.Add(-2 * time.Hour); !off.Before(start) && off.Before(end) {
				flights = append(flights, map[string]any{"actual_off": off, "actual_on": l.on,
					"destination": map[string]any{"code_icao": l.icao}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"flights": flights, "links": nil, "num_pages": 1})
	})
	web.Reply("GET www.sec.gov/files/company_tickers.json", http.StatusOK,
		`{"0":{"cik_str":99,"ticker":"ACMX","title":"Acme Holdings Inc"}}`)
	web.Reply("GET data.sec.gov/submissions/CIK0000000099.json", http.StatusOK, fmt.Sprintf(`{"cik":"99",`+
		`"name":"Acme Holdings Inc","filings":{"recent":{"accessionNumber":["0000000099-26-000001"],"form":["DEFM14A"],`+
		`"filingDate":["%s"],"primaryDocument":["proxy.htm"],"items":[""]}}}`, now.AddDate(0, 0, -20).Format(time.DateOnly)))
}

// aircraftRun is one enumeration of Acme Holdings by an engine with the SEC,
// FAA and FlightAware sources, on the database in cfg.Dir. It returns once
// everything found was handled.
func aircraftRun(t *testing.T, cfg *config.Config, web *plugintest.Web, log *slog.Logger) (et.Session, *dbt.Entity) {
	t.Helper()
	reg := registry.NewRegistry(log)
	for _, p := range []et.Plugin{edgar.NewEDGAR(), aircraftregistry.NewAircraftRegistry(),
		flighthistory.NewFlightAware()} {
		if err := p.Start(reg); err != nil {
			t.Fatal(err)
		}
	}
	mgr := sessions.NewManager(log, reg)
	dis := dispatcher.NewDispatcher(log, reg, mgr)
	sess, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plugintest.End(t, dis, sess) })
	for _, c := range []*http.Client{sess.Clients().General, sess.Clients().Bulk} {
		c.Transport = web
	}

	acme, err := org.CreateOrgAsset(sess, nil, nil, &oamorg.Organization{Name: "Acme Holdings Inc"},
		&et.Source{Name: "Test", Confidence: 100})
	if err != nil {
		t.Fatal(err)
	}
	sess.Scope().Add(acme.Asset)
	if err := dis.DispatchEvent(&et.Event{Name: "Acme", Entity: acme, Session: sess}); err != nil {
		t.Fatal(err)
	}

	// the registration is found by one source and handled by the next, so the
	// run is over once an Identifier was handled and nothing is left
	deadline := time.Now().Add(40 * time.Second)
	for {
		var open, identifiers int64
		for _, atype := range oam.AssetList {
			queued, leased, done, err := sess.Backlog().Counts(atype)
			if err != nil {
				t.Fatal(err)
			}
			open += queued + leased
			if atype == oam.Identifier {
				identifiers = done
			}
		}
		if open == 0 && identifiers > 0 {
			return sess, acme
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d assets were still to be handled, and %d identifiers were; requests: %v", open, identifiers,
				web.Requests())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestAircraftLeadsEndToEnd enumerates an organization twice with the shipped
// configuration file and a made-up web, and reads the leads with the visits
// lens. FlightAware has a key in the second run only, and then asks about the
// aircraft the first run stored. What the sources find never reaches the
// scope, and nothing is kept of a private owner.
func TestAircraftLeadsEndToEnd(t *testing.T) {
	downloads := t.TempDir()
	t.Setenv("TMPDIR", downloads) // where the sources keep their files
	t.Setenv("TMP", downloads)    // the same on Windows
	logPath := filepath.Join(t.TempDir(), "engine.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logFile.Close() }()
	log := slog.New(slog.NewTextHandler(logFile, &slog.HandlerOptions{Level: slog.LevelDebug}))

	web := plugintest.NewSession(t).Web()
	aircraftWeb(t, web, time.Now().UTC())
	asked := func(host string) int {
		n := 0
		for _, r := range web.Requests() {
			if strings.HasPrefix(r, "GET "+host+"/") {
				n++
			}
		}
		return n
	}

	cfg := aircraftConfig(t)
	first, _ := aircraftRun(t, cfg, web, log)
	first.Kill() // or the second run would join its finished job
	if n := asked("aeroapi.flightaware.com"); n != 0 {
		t.Errorf("FlightAware was asked %d times without a key", n)
	}
	if n := asked("registry.faa.gov"); n != 1 {
		t.Errorf("the FAA's file was downloaded %d times, want once", n)
	}

	t.Setenv("AMASS_SECRET_FLIGHTAWARE_APIKEY", "test-key")
	again := aircraftConfig(t)
	again.Dir = cfg.Dir
	sess, acme := aircraftRun(t, again, web, log)
	if n := asked("registry.faa.gov"); n != 1 {
		t.Errorf("the FAA's file was downloaded %d times in two runs, want once", n)
	}

	ctx := context.Background()
	g := oamrepo.New(sess.DB(), again)
	root, err := g.GetAsset(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	r, err := lens.FindMergers(ctx, g, oamrepo.Catalog{}, root, lens.LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Aircraft) != 1 || r.Aircraft[0].Registration != "N0AC1" || r.Aircraft[0].Months != 6 {
		t.Errorf("aircraft = %+v", r.Aircraft)
	}
	if len(r.Filings) != 1 || r.Filings[0].Form != "DEFM14A" {
		t.Errorf("filings = %+v", r.Filings)
	}
	if len(r.Visits) != 1 || r.Visits[0].Code != "KVBT" || r.Visits[0].Landings != 2 || r.Visits[0].PointsTo != "Walmart" {
		t.Errorf("visits worth a look = %+v", r.Visits)
	}
	if len(r.Regular) == 0 || r.Regular[0].Code != "ZZA1" {
		t.Errorf("regular airports = %+v", r.Regular)
	}
	t.Logf("the lens says:\n%s", r.Text())

	// nothing of the private owners in the FAA's file is in what the sources
	// kept, in the database or in the log
	for _, dir := range []string{downloads, cfg.Dir, filepath.Dir(logPath)} {
		if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err == nil && (bytes.Contains(bytes.ToUpper(data), []byte("JANE")) || strings.HasSuffix(path, ".zip")) {
				t.Errorf("%s holds what the FAA's file says of a private owner", path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	// a lead is not an asset, and the scope is what it was
	orgs, err := sess.DB().FindEntitiesByType(ctx, oam.Organization, time.Now().Add(-time.Hour), 10)
	if err != nil || len(orgs) != 1 {
		t.Errorf("%d organizations are stored, %v; want only the subject", len(orgs), err)
	}
	if got := sess.Scope().Organizations(); len(got) != 1 {
		t.Errorf("the scope has %d organizations", len(got))
	}
	if got := sess.Scope().Domains(); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("the scope's domains = %v", got)
	}
	if st := sess.Scope().Standing(&oamorg.Organization{Name: "Walmart"}); st == et.InScope || st == et.StandingAdmitted {
		t.Errorf("the company the airport points to stands %s", st)
	}
}
