// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// A company's aircraft are stored with what the registry says of them and
// dispatched, and neither the scope nor the organizations grow.
func TestCompanyAircraftAreStored(t *testing.T) {
	srv := &faa{data: registryZip(t,
		row{reg: "0AC1", name: "ACME WIDGETS INC", issued: "20240517"},
		row{reg: "0AC2", name: "ACME WIDGETS LLC", kind: "7", model: turboprop, aircraft: "4", engine: "2"},
		row{reg: "0EX1", name: "EXAMPLE HOLDINGS LLC", kind: "7", coOwner: "ROE RICHARD"},
	)}
	sess := registrySession(t, srv)
	p := newRegistry(t.TempDir())
	orgent := ownOrg(t, sess, "Acme Widgets, Inc.")
	inScope := len(sess.Scope().Organizations())
	want := []string{"aircraft_registration:N0AC1", "aircraft_registration:N0AC2"}
	if got := look(t, p, sess, orgent); !slices.Equal(got, want) {
		t.Errorf("dispatched %v, want %v", got, want)
	}
	if got := registrations(sess, orgent); !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}
	if !marked(p, sess, orgent) {
		t.Error("the organization was not marked as asked")
	}

	// the registrant is named as the organization is
	for _, info := range []graph.AircraftInfo{
		{Registration: "N0AC1", Model: `ACME JETS INC "SWIFT" 200`, Registrant: "Acme Widgets, Inc.", Year: 1998,
			Since: "2024-05-17", Source: "FAA-Aircraft-Registry"},
		{Registration: "N0AC2", Model: "ACME PROPS TURBO 9", Registrant: "Acme Widgets, Inc.", Year: 1998,
			Since: "2020-01-31", Source: "FAA-Aircraft-Registry"},
	} {
		if got := record(t, sess, info.Registration); got != info {
			t.Errorf("%s: %+v, want %+v", info.Registration, got, info)
		}
	}
	orgs, err := sess.DB().FindEntitiesByType(context.Background(), oam.Organization, time.Now().Add(-time.Hour), 0)
	if err != nil || len(orgs) != 1 || len(sess.Scope().Organizations()) != inScope {
		t.Errorf("%d organizations are stored (%v) and %d in scope, want the one", len(orgs), err,
			len(sess.Scope().Organizations()))
	}
	// the FAA refuses the name of Go's client, and one with a web address
	if len(srv.agents) != 1 || !strings.HasPrefix(srv.agents[0], "OWASP-Amass/") ||
		strings.Contains(srv.agents[0], "://") {
		t.Errorf("asked as %q", srv.agents)
	}
}

// An organization is found by any name it is known by, and that name is the
// registrant's.
func TestFoundByAnotherName(t *testing.T) {
	sess := registrySession(t, &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})})
	p := newRegistry(t.TempDir())
	orgent := ownOrg(t, sess, "Example Group")
	if _, err := org.CreateOrgNameClaim(sess, orgent, "Acme Widgets", p.source); err != nil {
		t.Fatal(err)
	}
	if got := look(t, p, sess, orgent); len(got) != 1 {
		t.Fatalf("dispatched %v", got)
	}
	if got := record(t, sess, "N0AC1").Registrant; got != "Acme Widgets" {
		t.Errorf("the registrant is %q", got)
	}
}

// Nothing the plugin leaves on disk holds a name: not a private owner's, not a
// company's named after its owner, nor what an earlier version kept. Another
// run finds the organization in what is there.
func TestNoNamesOnDisk(t *testing.T) {
	names := []string{"DOE", "ROE", "JANE", "JOHN", "MARY", "RICHARD", "SMITH", "EXAMPLE WAY", "ANYTOWN",
		"ACME WIDGETS", "EXAMPLE HOLDINGS"}
	private := []row{
		{reg: "0JD1", name: "DOE JANE Q", kind: "1"},
		{reg: "0JD2", name: "DOE JOHN", kind: "4", coOwner: "DOE JANE"},
		{reg: "0JD3", name: "JANE DOE LLC", kind: "7"},
		{reg: "0JD4", name: "SMITH JOHN A INC"},
		{reg: "0JD5", name: "JOHN AND MARY SMITH LLC", kind: "7"},
	}
	srv := &faa{data: registryZip(t, append(private,
		row{reg: "0AC1", name: "ACME WIDGETS INC"},
		row{reg: "0AC2", name: "ACME WIDGETS INC", model: homeBuilt, aircraft: "4", engine: "2"},
		row{reg: "0EX1", name: "EXAMPLE HOLDINGS LLC", kind: "7", coOwner: "ROE RICHARD"},
	)...)}
	dir := t.TempDir()
	// what the first version kept, and the download of a run that was killed,
	// where an open file keeps its name
	for name, data := range map[string][]byte{
		"company-aircraft.json":                  []byte(`[{"registration":"N0JD3","registrant":"JANE DOE LLC","fleet":1}]`),
		"company-aircraft.json.tmp":              []byte(`[{"registration":"N0JD3","registrant":"JANE DOE`),
		strings.Replace(rawPattern, "*", "1", 1): srv.data,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sess := registrySession(t, srv)
	if got := look(t, newRegistry(dir), sess, ownOrg(t, sess, "Acme Widgets")); len(got) != 2 {
		t.Errorf("dispatched %v", got)
	}
	if got := record(t, sess, "N0AC2").Model; got != "" {
		t.Errorf("a home-built aircraft is stored as %q", got)
	}
	if got := files(t, dir); !slices.Equal(got, []string{keptFile}) {
		t.Errorf("the directory holds %v, want the kept file alone", got)
	}
	for _, name := range files(t, dir) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range names {
			if strings.Contains(strings.ToUpper(string(data)), word) {
				t.Errorf("%s holds %q", name, word)
			}
		}
	}

	again := registrySession(t, srv)
	if got := look(t, newRegistry(dir), again, ownOrg(t, again, "Example Holdings")); !slices.Equal(got,
		[]string{"aircraft_registration:N0EX1"}) {
		t.Errorf("from the kept file: %v", got)
	}
	if srv.asked() != 1 {
		t.Errorf("the registry was downloaded %d times", srv.asked())
	}
}

// Within the TTL a run asks the registry nothing and dispatches the stored
// aircraft again, for the sources that ask by registration: not those that are
// no longer the organization's, nor another source's.
func TestDispatchedAgainWithinTheTTL(t *testing.T) {
	srv := &faa{data: registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"},
		row{reg: "0AC2", name: "ACME WIDGETS INC"}, row{reg: "0AC3", name: "ACME WIDGETS INC"},
		row{reg: "0AC4", name: "ACME WIDGETS INC"})}
	first := registrySession(t, srv)
	p := newRegistry(t.TempDir())
	acme := ownOrg(t, first, "Acme Widgets")
	if got := look(t, p, first, acme); len(got) != 4 {
		t.Fatalf("dispatched %v", got)
	}
	time.Sleep(time.Second) // SQLite tells records apart by the second
	for reg, info := range map[string]graph.AircraftInfo{
		"N0AC2": {Registrant: "Acme Widgets", Former: true, Source: p.source.Name},
		"N0AC3": {Registrant: "Example Holdings", Source: p.source.Name},
		"N0AC4": {Registrant: "Acme Widgets", Source: "Another-Registry"},
	} {
		info.Registration = reg
		value, err := graph.EncodeProperty(info)
		if err != nil {
			t.Fatal(err)
		}
		for _, ident := range org.OrgIdentifiers(first, acme, graph.AircraftIdentifier) {
			if ident.Asset.(*oamgen.Identifier).ID != reg {
				continue
			}
			if _, err := first.DB().CreateEntityProperty(context.Background(), ident, &oamgen.SimpleProperty{
				PropertyName: graph.AircraftProperty, PropertyValue: value, DataSource: info.Source}); err != nil {
				t.Fatal(err)
			}
		}
	}

	// as a new process would, with nothing on disk
	later := laterSession(t, first, srv, acme, false)
	if got := look(t, newRegistry(t.TempDir()), later, acme); !slices.Equal(got,
		[]string{"aircraft_registration:N0AC1"}) {
		t.Errorf("dispatched %v, want N0AC1", got)
	}
	if srv.asked() != 1 {
		t.Errorf("the registry was downloaded %d times", srv.asked())
	}
}

// stoppingDB ends the session once it has stored the record of one aircraft.
type stoppingDB struct {
	repository.Repository
	stop func()
}

func (s stoppingDB) CreateEntityProperty(ctx context.Context, ent *dbt.Entity,
	prop oam.Property) (*dbt.EntityTag, error) {
	tag, err := s.Repository.CreateEntityProperty(ctx, ent, prop)
	if prop.Name() == graph.AircraftProperty {
		s.stop()
	}
	return tag, err
}

// A run that is stopped while it stores the aircraft leaves the organization
// unmarked, and the next one stores the rest.
func TestStoppedHalfway(t *testing.T) {
	srv := &faa{data: registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"},
		row{reg: "0AC2", name: "ACME WIDGETS INC"}, row{reg: "0AC3", name: "ACME WIDGETS INC"})}
	dir := t.TempDir()
	base := registrySession(t, srv)
	stopped := registrySession(t, srv)
	stopped.WrapDB(func(repository.Repository) repository.Repository { return stoppingDB{base.DB(), stopped.Kill} })
	acme := ownOrg(t, stopped, "Acme Widgets")
	look(t, newRegistry(dir), stopped, acme)
	if got := registrations(base, acme); len(got) != 1 {
		t.Fatalf("the stopped run stored %v, want one", got)
	}

	later := laterSession(t, base, srv, acme, false)
	p := newRegistry(dir)
	if marked(p, later, acme) {
		t.Error("the organization was marked by the run that was stopped")
	}
	if got := look(t, p, later, acme); len(got) != 3 || len(registrations(later, acme)) != 3 {
		t.Errorf("the next run dispatched %v and stored %v", got, registrations(later, acme))
	}
	if !marked(p, later, acme) {
		t.Error("the organization was not marked once all was stored")
	}
}

// An organization without aircraft is marked as asked.
func TestNoAircraft(t *testing.T) {
	sess := registrySession(t, &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})})
	p := newRegistry(t.TempDir())
	orgent := ownOrg(t, sess, "Example Holdings")
	if got := look(t, p, sess, orgent); len(got) != 0 || !marked(p, sess, orgent) {
		t.Errorf("dispatched %v, marked = %v", got, marked(p, sess, orgent))
	}
}

// Since is the date the certificate was issued, and empty for what is no date.
func TestSince(t *testing.T) {
	for issued, want := range map[string]string{"20240517": "2024-05-17", "2024/05/17": "2024-05-17", " ": "",
		"20241399": "", "00000000": "", "2024": "", "UNKNOWN": ""} {
		data := registryZip(t, row{name: "ACME WIDGETS INC", issued: issued})
		kept, _, err := readRegistry(bytes.NewReader(data), int64(len(data)), time.Now())
		if err != nil || len(kept) != 1 || kept[0].Since != want {
			t.Errorf("%q: %+v, %v; want %q", issued, kept, err, want)
		}
	}
}

// Without its transformation in the configuration, and for an organization
// outside the footprint, nothing is asked, stored or marked.
func TestOnlyWhenNamedAndOnlyInTheFootprint(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}

	unnamed := registrySession(t, srv)
	delete(unnamed.Config().Transformations, "Organization->FAA-Aircraft-Registry")
	stranger := registrySession(t, srv)
	ownOrg(t, stranger, "Example Holdings")
	for what, tc := range map[string]struct {
		sess   *plugintest.Session
		orgent *dbt.Entity
	}{
		"not named in the configuration": {unnamed, ownOrg(t, unnamed, "Acme Widgets")},
		"outside the footprint": {stranger, stranger.Asset(t, &oamorg.Organization{ID: "acme",
			Name: "Acme Widgets"})},
	} {
		dir := t.TempDir()
		p := newRegistry(dir)
		if got := look(t, p, tc.sess, tc.orgent); len(got) != 0 {
			t.Errorf("%s: dispatched %v", what, got)
		}
		if got := registrations(tc.sess, tc.orgent); len(got) != 0 {
			t.Errorf("%s: stored %v", what, got)
		}
		if got := tc.sess.Web().Requests(); len(got) != 0 {
			t.Errorf("%s: asked %v", what, got)
		}
		if marked(p, tc.sess, tc.orgent) || len(files(t, dir)) != 0 {
			t.Errorf("%s: the organization was marked or a file was written", what)
		}
	}
}

// Only a company's own business aircraft with a registration in force are
// kept from the registry.
func TestWhichRowsAreKept(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for what, tc := range map[string]struct {
		row  row
		kept bool
	}{
		"a corporation":                {row{name: "ACME WIDGETS INC"}, true},
		"a limited liability company":  {row{name: "ACME WIDGETS LLC", kind: "7"}, true},
		"a non-citizen corporation":    {row{name: "ACME WIDGETS INC", kind: "8"}, true},
		"a trainee's registration":     {row{name: "ACME WIDGETS INC", status: "T"}, true},
		"a renewal notice was mailed":  {row{name: "ACME WIDGETS INC", status: "25", expiry: "20270131"}, true},
		"it expires today":             {row{name: "ACME WIDGETS INC", expiry: "20261201"}, true},
		"it has no expiration date":    {row{name: "ACME WIDGETS INC", expiry: " "}, true},
		"a single-engine turboprop":    {row{name: "ACME WIDGETS INC", model: turboprop, aircraft: "4", engine: "2"}, true},
		"an individual":                {row{name: "DOE JANE Q", kind: "1"}, false},
		"an individual, as a company":  {row{name: "ACME WIDGETS INC", kind: "1"}, false},
		"a partnership":                {row{name: "ACME WIDGETS INC", kind: "2"}, false},
		"a co-owner":                   {row{name: "ACME WIDGETS INC", kind: "4"}, false},
		"a non-citizen co-owner":       {row{name: "ACME WIDGETS INC", kind: "9"}, false},
		"a government":                 {row{name: "ACME CITY CORP", kind: "5"}, false},
		"no registrant type":           {row{name: "ACME WIDGETS INC", kind: " "}, false},
		"a person's name on a company": {row{name: "DOE JANE"}, false},
		"a middle initial":             {row{name: "JANE Q DOE LLC", kind: "7"}, false},
		"no name":                      {row{}, false},
		"it has expired":               {row{name: "ACME WIDGETS INC", expiry: "20261130"}, false},
		"the status says expired":      {row{name: "ACME WIDGETS INC", status: "27"}, false},
		"it was revoked":               {row{name: "ACME WIDGETS INC", status: "9"}, false},
		"it is pending":                {row{name: "ACME WIDGETS INC", status: "R"}, false},
		"it was sold":                  {row{name: "ACME WIDGETS INC", status: "7"}, false},
		"an airliner":                  {row{name: "ACME WIDGETS INC", model: airliner}, false},
		"a crop duster":                {row{name: "ACME WIDGETS INC", model: duster, aircraft: "4", engine: "2"}, false},
		"a model that is not listed":   {row{name: "ACME WIDGETS INC", model: "9990009"}, false},
		"piston engines":               {row{name: "ACME WIDGETS INC", engine: "1"}, false},
		"a helicopter":                 {row{name: "ACME WIDGETS INC", aircraft: "6", engine: "3"}, false},
		"fractionally owned":           {row{name: "ACME WIDGETS INC", fractional: "Y"}, false},
		"an owner trustee":             {row{name: "EXAMPLE BANK NA TRUSTEE"}, false},
		"an aircraft trust":            {row{name: "EXAMPLE AIRCRAFT TRUST INC"}, false},
		"a leasing company":            {row{name: "ACME WIDGETS LEASING LLC", kind: "7"}, false},
		"a leasing company, one word":  {row{name: "ACME AVLEASE INC"}, false},
		"a name that only has lease":   {row{name: "PLEASANT WIDGETS INC"}, true},
		"a fractional company":         {row{name: "EXAMPLE FRACTIONAL JETS INC"}, false},
		"no registration":              {row{name: "ACME WIDGETS INC", reg: " "}, false},
	} {
		// a registry without any company's aircraft is not believed
		data := registryZip(t, row{reg: "0EX1", name: "EXAMPLE HOLDINGS INC"}, tc.row)
		kept, rows, err := readRegistry(bytes.NewReader(data), int64(len(data)), now)
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if rows != 2 || kept[0].Registration != "N0EX1" || (len(kept) == 2) != tc.kept {
			t.Errorf("%s: read %d rows and kept %+v, want kept = %v", what, rows, kept, tc.kept)
		}
	}
}

// More aircraft than a company has for its own use are a fleet, of which none
// is stored, whether its aircraft are small or airliners. The organization is
// looked up in every run: marked as asked, it would have the aircraft sent on
// that were stored when it had fewer.
func TestFleetsAreNotStored(t *testing.T) {
	most := loadRules().MaxAircraft
	rows := func(name, model string, n int) []row {
		var out []row
		for i := range n {
			out = append(out, row{reg: fmt.Sprintf("0%03d", i), name: name, model: model})
		}
		return out
	}
	charter := rows("ACME WIDGETS INC", jet, most+1)
	airline := append(rows("ACME WIDGETS INC", airliner, most), row{reg: "0AC1", name: "ACME WIDGETS INC"})
	for what, tc := range map[string]struct {
		rows []row
		want int
	}{
		"a charter company": {charter, 0},
		"an airline":        {airline, 0},
		"the most":          {charter[:most], most},
	} {
		sess := registrySession(t, &faa{data: registryZip(t, tc.rows...)})
		p := newRegistry(t.TempDir())
		var log bytes.Buffer
		sess.SetLog(slog.New(slog.NewTextHandler(&log, nil)))
		orgent := ownOrg(t, sess, "Acme Widgets")
		if got := look(t, p, sess, orgent); len(got) != tc.want || len(registrations(sess, orgent)) != tc.want {
			t.Errorf("%s: dispatched %d and stored %d aircraft, want %d", what, len(got),
				len(registrations(sess, orgent)), tc.want)
		}
		if logged := strings.Contains(log.String(), "airline fleet"); logged != (tc.want == 0) {
			t.Errorf("%s: logged as a fleet = %v", what, logged)
		}
		if marked(p, sess, orgent) != (tc.want > 0) {
			t.Errorf("%s: marked as asked = %v", what, tc.want == 0)
		}
	}
}
