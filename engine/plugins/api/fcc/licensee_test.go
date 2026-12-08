// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fcc

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// fmQueryAnswer is the FM Query's text output for a made-up station: its
// licensed record and an auxiliary facility's record.
const fmQueryAnswer = `|WACM-FM     |90.1  MHz |FM |211 |ND  |                    |A  |-  |LIC    |SPRINGFIELD              |NY |US |BLED-20200101AAA    |0.5    kW |0.5    kW |-40.0   |-40.0   |99001      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME COLLEGE                                                                |   0.00 km |   0.00 mi |  0.00 deg |180.   m|180.0  m|-         |-       |-       |       m|202001010 |0000000000000000000000000000000a   |0000000000000000000000000000000b   |
|WACM-FM     |90.1  MHz |FA |211 |ND  |                    |A  |-  |USE    |SPRINGFIELD              |NY |US |-                   |-      kW |-      kW |-       |-       |99001      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME COLLEGE                                                                |   0.00 km |   0.00 mi |  0.00 deg |-      m|-      m|-         |-       |-       |       m|0         |0000-2020-01-01                    |-                                  |
`

func fccSession(t *testing.T) (*fcc, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Web().Handle("GET transition.fcc.gov/fcc-bin/fmq", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("call") != "WACM-FM" || r.URL.Query().Get("list") != "4" {
			return
		}
		_, _ = io.WriteString(w, fmQueryAnswer)
	})

	f := NewFCC().(*fcc)
	f.rlimit = rate.NewLimiter(rate.Inf, 1)
	f.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	f.licensee = &licensee{name: f.name + "-Licensee-Handler", plugin: f}
	return f, sess
}

func TestCallSign(t *testing.T) {
	for name, want := range map[string]string{
		"wacm-fm":      "WACM-FM",
		"WACM FM":      "WACM-FM",
		"kacm-lp":      "KACM-LP",
		"wacm":         "",
		"acme college": "",
		"wacm-tv":      "",
		"xacm-fm":      "",
	} {
		if got := callSign(name); got != want {
			t.Errorf("callSign(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestLicensedStation(t *testing.T) {
	s, ok := licensedStation(parseFMQuery(fmQueryAnswer), "WACM-FM")
	if !ok || s.Licensee != "ACME COLLEGE" || s.FacilityID != "99001" || s.City != "SPRINGFIELD" || s.Service != "FM" {
		t.Fatalf("station = %+v, %v", s, ok)
	}
	if _, ok := licensedStation(parseFMQuery(fmQueryAnswer), "WXYZ-FM"); ok {
		t.Error("another call sign matched")
	}
	if got := parseFMQuery("<html>FCC Website Error</html>"); len(got) != 0 {
		t.Errorf("an error page gave records: %+v", got)
	}
}

// The station's licensee is stored as the FCC states it: the licensee
// --org_unit--> the station, which holds its facility ID, and the licensee
// is dispatched. An organization whose name is not a call sign is not
// looked up.
func TestLicenseeStored(t *testing.T) {
	f, sess := fccSession(t)
	station := sess.Asset(t, &oamorg.Organization{ID: "wacm:test", Name: "wacm-fm"})
	d := &plugintest.Dispatcher{}
	if err := f.licensee.check(&et.Event{Entity: station, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	edges, _ := sess.DB().IncomingEdges(ctx, station, time.Time{}, "org_unit")
	var parents []*dbt.Entity
	for _, e := range edges {
		if ent, err := sess.DB().FindEntityById(ctx, e.FromEntity.ID); err == nil {
			parents = append(parents, ent)
		}
	}
	if len(parents) != 1 {
		t.Fatalf("licensees = %v", parents)
	}
	if o, ok := parents[0].Asset.(*oamorg.Organization); !ok || !strings.Contains(o.Name, "acme college") {
		t.Errorf("licensee = %+v", parents[0].Asset)
	}
	if ids := org.OrgIdentifiers(sess, station, FacilityIDIdentifier); len(ids) != 1 {
		t.Errorf("facility IDs = %v", ids)
	}
	if !slices.ContainsFunc(d.Names(), func(n string) bool { return strings.Contains(n, "acme college") }) {
		t.Errorf("dispatched %v, want the licensee", d.Names())
	}

	other := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: "acme widgets"})
	before := len(sess.Web().Requests())
	if err := f.licensee.check(&et.Event{Entity: other, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	if len(sess.Web().Requests()) != before {
		t.Error("an organization whose name is not a call sign was looked up")
	}
}
