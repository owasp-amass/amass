// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ised

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/dbase"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// extract is a broadcasting extract of made-up stations: an operational FM
// station, an AM station listed by its call sign alone (with the one-letter
// banner AM stations carry), a TV station only
// approved, and a station with no licensee named.
func extract(t *testing.T) []byte {
	t.Helper()
	table := dbase.Build([]dbase.Field{
		{Name: "CALLS_BANR", Type: 'C', Length: 14},
		{Name: "NAME", Type: 'C', Length: 40},
		{Name: "ADDR1", Type: 'C', Length: 40},
	}, [][]string{
		{"CJAC-FM     OP", "Collège Acme", "1 Acme Road"},
		{"CJAC        O", "Acme Radio Inc.", ""},
		{"CJAC-TV     AP", "Acme Television Inc.", ""},
		{"CKAC-FM     OP", "", ""},
	}, -1)

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{"comments.dbf": table, "fmstatio.dbf": {0}} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func isedSession(t *testing.T) (*ised, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	data := extract(t)
	sess.Web().Handle("GET www.ic.gc.ca/engineering/BC_DBF_FILES/baserad.zip", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data)
	})

	p := NewISED().(*ised)
	p.dir = t.TempDir()
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p.licensee = &licensee{name: p.name + "-Licensee-Handler", plugin: p}
	return p, sess
}

func TestStationKey(t *testing.T) {
	for name, want := range map[string]string{
		"cjac-fm":      "CJAC-FM",
		"CJAC FM":      "CJAC-FM",
		"cjac-am":      "CJAC",
		"cjac-dt":      "CJAC-DT",
		"cjac":         "",
		"wacm-fm":      "",
		"cxac-fm":      "",
		"acme college": "",
		"cjac-fm-2":    "",
	} {
		if got := stationKey(name); got != want {
			t.Errorf("stationKey(%q) = %q, want %q", name, got, want)
		}
	}
}

func orgUnitParents(t *testing.T, sess *plugintest.Session, station *dbt.Entity) []string {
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

// An operational station's licensee is stored as the regulator states it,
// and the extract is downloaded once; a station only approved, one with no
// licensee named and a name that is not a call sign store nothing.
func TestLicenseeStored(t *testing.T) {
	p, sess := isedSession(t)
	d := &plugintest.Dispatcher{}
	check := func(name string) []string {
		station := sess.Asset(t, &oamorg.Organization{ID: name + ":test", Name: name})
		if err := p.licensee.check(&et.Event{Entity: station, Session: sess, Dispatcher: d}); err != nil {
			t.Fatal(err)
		}
		return orgUnitParents(t, sess, station)
	}

	for name, want := range map[string]string{"cjac-fm": "acme", "cjac am": "acme radio"} {
		if got := check(name); len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("%s: licensees = %v, want %s", name, got, want)
		}
	}
	for _, name := range []string{"cjac-tv", "ckac-fm", "acme widgets"} {
		if got := check(name); len(got) != 0 {
			t.Errorf("%s: licensees = %v, want none", name, got)
		}
	}

	downloads := 0
	for _, r := range sess.Web().Requests() {
		if strings.Contains(r, "baserad.zip") {
			downloads++
		}
	}
	if downloads != 1 {
		t.Errorf("the extract was downloaded %d times, want once", downloads)
	}
}

func TestReadIndexKeepsAccents(t *testing.T) {
	p, sess := isedSession(t)
	index, err := p.licensees(&et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{}})
	if err != nil {
		t.Fatal(err)
	}
	if index["CJAC-FM"] != "Collège Acme" || index["CJAC"] != "Acme Radio Inc." {
		t.Errorf("index = %q", index)
	}
	if _, ok := index["CJAC-TV"]; ok {
		t.Error("an approved station is in the index")
	}
}
