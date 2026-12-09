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

// The queries' text output for made-up stations: an FM station's licensed
// record and an auxiliary facility's, an AM station's day and night
// records beside another station whose call sign it prefixes, and a TV
// station's distributed transmitter and main records.
const (
	fmAnswer = `|WACM-FM     |90.1  MHz |FM |211 |ND  |                    |A  |-  |LIC    |SPRINGFIELD              |NY |US |BLED-20200101AAA    |0.5    kW |0.5    kW |-40.0   |-40.0   |99001      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME COLLEGE                                                                |   0.00 km |   0.00 mi |  0.00 deg |180.   m|180.0  m|-         |-       |-       |       m|202001010 |0000000000000000000000000000000a   |0000000000000000000000000000000b   |
|WACM-FM     |90.1  MHz |FA |211 |ND  |                    |A  |-  |USE    |SPRINGFIELD              |NY |US |-                   |-      kW |-      kW |-       |-       |99001      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME COLLEGE                                                                |   0.00 km |   0.00 mi |  0.00 deg |-      m|-      m|-         |-       |-       |       m|0         |0000-2020-01-01                    |-                                  |
`
	amAnswer = `|WACM        |810   kHz |AM |    |DAY |Daytime             |A  |-  |LIC    |SPRINGFIELD              |NY |US |BL-20200101AAA         |50.0   kW |           |H       |-       |99002      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME RADIO, LLC                                                             |   0.00 km |   0.00 mi |  0.00 deg |100001    |0000000000000000000000000000000c   |0000000000000000000000000000000d   |
|WACM        |810   kHz |AM |    |NIG |Nighttime           |A  |-  |LIC    |SPRINGFIELD              |NY |US |BL-20200101AAA         |50.0   kW |           |H       |-       |99002      |N |42 |0  |0.0   |W |75  |0  |0.0   |ACME RADIO, LLC                                                             |   0.00 km |   0.00 mi |  0.00 deg |100001    |0000000000000000000000000000000c   |0000000000000000000000000000000e   |
|WACMX       |1380  kHz |AM |    |DAY |Daytime             |D  |B  |LIC    |SHELBYVILLE              |AL |US |BL-6092                |1.0    kW |           |A       |-       |99009      |N |31 |0  |0.0   |W |86  |0  |0.0   |SOMEONE ELSE                                                                |   0.00 km |   0.00 mi |  0.00 deg |100002    |0000000000000000000000000000000f   |00000000000000000000000000000010   |
`
	tvAnswer = `|WACM        |-         |DRT|5   |ND  |-                   |1  |-  |LIC    |SPRINGFIELD              |NY |US |             0000100003|3.     kW |-         |-       |-       |99003      |N |42 |0  |0.0   |W |73  |0  |0.0   |ACME TELEVISION, LLC                                                        |   0.00 km |   0.00 mi |     0.00 deg |-      m|          |-         |-         |-         |17.     |100003    |6  |00000000000000000000000000000011   |00000000000000000000000000000012   |
|WACM        |-         |DTV|35  |DA  |-                   |1  |-  |LIC    |SPRINGFIELD              |NY |US |             0000100004|1000.  kW |-         |392.0   |-       |99003      |N |42 |0  |0.0   |W |74  |0  |0.0   |ACME TELEVISION, LLC                                                        |   0.00 km |   0.00 mi |     0.00 deg |648.8  m|          |-         |0.        |1000001   |106.    |100004    |6  |00000000000000000000000000000013   |00000000000000000000000000000014   |
`
)

func fccSession(t *testing.T) (*fcc, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	for path, answer := range map[string]string{"fmq": fmAnswer, "amq": amAnswer, "tvq": tvAnswer} {
		sess.Web().Handle("GET transition.fcc.gov/fcc-bin/"+path, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("call") != "WACM" || r.URL.Query().Get("list") != "4" {
				return
			}
			_, _ = io.WriteString(w, answer)
		})
	}

	f := NewFCC().(*fcc)
	f.rlimit = rate.NewLimiter(rate.Inf, 1)
	f.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	f.licensee = &licensee{name: f.name + "-Licensee-Handler", plugin: f}
	return f, sess
}

func TestCallSign(t *testing.T) {
	for name, want := range map[string]string{
		"wacm-fm":      "WACM FM FM",
		"WACM FM":      "WACM FM FM",
		"kacm-lp":      "KACM LP FM",
		"wacm am":      "WACM AM AM",
		"wacm-tv":      "WACM TV TV",
		"wacm-dt":      "WACM DT TV",
		"wacm":         "",
		"kpmg":         "",
		"acme college": "",
		"xacm-fm":      "",
		"wacm-xx":      "",
		"wacm-fm-2":    "",
	} {
		call, suffix, b, ok := callSign(name)
		got := ""
		if ok {
			got = call + " " + suffix + " " + b.Band
		}
		if got != want {
			t.Errorf("callSign(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestLicensedStation(t *testing.T) {
	for name, want := range map[string]station{
		"wacm-fm": {CallSign: "WACM-FM", Service: "FM", Licensee: "ACME COLLEGE", FacilityID: "99001"},
		"wacm-am": {CallSign: "WACM", Service: "AM", Licensee: "ACME RADIO, LLC", FacilityID: "99002"},
		"wacm-tv": {CallSign: "WACM", Service: "DRT", Licensee: "ACME TELEVISION, LLC", FacilityID: "99003"},
	} {
		call, suffix, b, _ := callSign(name)
		answer := map[string]string{"FM": fmAnswer, "AM": amAnswer, "TV": tvAnswer}[b.Band]
		s, ok := licensedStation(parseQuery(answer), call, suffix, b)
		if !ok || s.CallSign != want.CallSign || s.Service != want.Service || s.Licensee != want.Licensee ||
			s.FacilityID != want.FacilityID {
			t.Errorf("%s: station = %+v, %v; want %+v", name, s, ok, want)
		}
	}
	call, suffix, b, _ := callSign("wxyz-fm")
	if _, ok := licensedStation(parseQuery(fmAnswer), call, suffix, b); ok {
		t.Error("another call sign matched")
	}
	if got := parseQuery("<html>FCC Website Error</html>"); len(got) != 0 {
		t.Errorf("an error page gave records: %+v", got)
	}
}

func licensees(t *testing.T, sess *plugintest.Session, station *dbt.Entity) []string {
	t.Helper()
	ctx := context.Background()
	edges, _ := sess.DB().IncomingEdges(ctx, station, time.Time{}, "org_unit")
	var out []string
	for _, e := range edges {
		if ent, err := sess.DB().FindEntityById(ctx, e.FromEntity.ID); err == nil {
			if o, ok := ent.Asset.(*oamorg.Organization); ok {
				out = append(out, o.Name)
			}
		}
	}
	return out
}

// Each band's licensee is stored as the FCC states it: the licensee
// --org_unit--> the station, which holds its facility ID, and the licensee
// is dispatched. An organization whose name is not a call sign with a band
// is not looked up.
func TestLicenseeStored(t *testing.T) {
	f, sess := fccSession(t)
	d := &plugintest.Dispatcher{}
	for name, want := range map[string]string{"wacm-fm": "acme college", "wacm am": "acme radio",
		"wacm-tv": "acme television"} {
		station := sess.Asset(t, &oamorg.Organization{ID: name + ":test", Name: name})
		if err := f.licensee.check(&et.Event{Entity: station, Session: sess, Dispatcher: d}); err != nil {
			t.Fatal(err)
		}
		if got := licensees(t, sess, station); len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("%s: licensees = %v, want %s", name, got, want)
		}
		if ids := org.OrgIdentifiers(sess, station, FacilityIDIdentifier); len(ids) != 1 {
			t.Errorf("%s: facility IDs = %v", name, ids)
		}
	}
	if !slices.ContainsFunc(d.Names(), func(n string) bool { return strings.Contains(n, "acme college") }) {
		t.Errorf("dispatched %v, want the licensees", d.Names())
	}

	before := len(sess.Web().Requests())
	for _, name := range []string{"acme widgets", "wacm"} {
		other := sess.Asset(t, &oamorg.Organization{ID: name + ":other", Name: name})
		if err := f.licensee.check(&et.Event{Entity: other, Session: sess, Dispatcher: d}); err != nil {
			t.Fatal(err)
		}
	}
	if len(sess.Web().Requests()) != before {
		t.Error("an organization whose name is not a call sign with a band was looked up")
	}
}
