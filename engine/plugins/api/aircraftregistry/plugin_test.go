// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

const route = "GET registry.faa.gov/database/ReleasableAircraft.zip"

// The tables' headers, as the FAA writes them: a byte order mark, a comma
// after the last column and a space before one name.
const (
	masterHeader = "\ufeffN-NUMBER,SERIAL NUMBER,MFR MDL CODE,ENG MFR MDL,YEAR MFR,TYPE REGISTRANT,NAME,STREET," +
		"STREET2,CITY,STATE,ZIP CODE,REGION,COUNTY,COUNTRY,LAST ACTION DATE,CERT ISSUE DATE,CERTIFICATION," +
		"TYPE AIRCRAFT,TYPE ENGINE,STATUS CODE,MODE S CODE,FRACT OWNER,AIR WORTH DATE,OTHER NAMES(1)," +
		"OTHER NAMES(2),OTHER NAMES(3),OTHER NAMES(4),OTHER NAMES(5),EXPIRATION DATE,UNIQUE ID,KIT MFR, KIT MODEL," +
		"MODE S CODE HEX,\r\n"
	referenceHeader = "\ufeffCODE,MFR,MODEL,TYPE-ACFT,TYPE-ENG,AC-CAT,BUILD-CERT-IND,NO-ENG,NO-SEATS,AC-WEIGHT," +
		"SPEED,TC-DATA-SHEET,TC-DATA-HOLDER,\r\n"
)

// The made-up models of the reference table. One's name has a quotation
// mark, which the FAA does not escape.
const (
	jet       = "9990001"
	turboprop = "9990002"
	airliner  = "9990003"
	duster    = "9990004"
	homeBuilt = "9990005" // named for the person who built it
)

const referenceTable = referenceHeader +
	jet + `,ACME JETS INC                 ,"SWIFT" 200         ,5,5 ,1,0,02,012,CLASS 3,0000,      ,     ,` + "\r\n" +
	turboprop + ",ACME PROPS                    ,TURBO 9             ,4,2 ,1,0,01,009,CLASS 1,0000,      ,     ,\r\n" +
	airliner + ",ACME AIRLINERS                ,JUMBO 1             ,5,5 ,1,0,02,180,CLASS 3,0000,      ,     ,\r\n" +
	duster + ",ACME DUSTERS                  ,CROP 1              ,4,2 ,1,0,01,001,CLASS 3,0000,      ,     ,\r\n" +
	homeBuilt + ",ROE RICHARD                   ,ROE SPECIAL         ,4,2 ,1,1,01,006,CLASS 1,0000,      ,     ,\r\n"

// row is a made-up registration. The zero value of each field but the name is
// a company's jet with a valid registration.
type row struct {
	reg, model, kind, name, coOwner  string
	aircraft, engine, status, expiry string
	fractional, issued               string
}

func (r row) String() string {
	or := func(v, otherwise string) string {
		if v == "" {
			return otherwise
		}
		return v
	}
	return fmt.Sprintf("%-5s,S-1                           ,%s,99999,1998,%s,%-50s,1 EXAMPLE WAY                    ,"+
		"                                 ,ANYTOWN           ,NY,13500     ,1,001,US,20250101,%-8s,1T        ,"+
		"%s,%-2s,%-2s,00000000,%-1s,20200101,%-50s,,,,,%-8s,00000001,,,00000000  ,\r\n",
		or(r.reg, "0AC1"), or(r.model, jet), or(r.kind, "3"), r.name, or(r.issued, "20200131"),
		or(r.aircraft, "5"), or(r.engine, "5"),
		or(r.status, "V"), r.fractional, r.coOwner, or(r.expiry, "20991231"))
}

// registryZip is the FAA's download with the rows in its master table.
func registryZip(t *testing.T, rows ...row) []byte {
	t.Helper()
	master := masterHeader
	for _, r := range rows {
		master += r.String()
	}
	return zipOf(t, map[string]string{"MASTER.txt": master, "ACFTREF.txt": referenceTable})
}

func zipOf(t *testing.T, tables map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, body := range tables {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// newRegistry is the plugin with a directory of the test's.
func newRegistry(dir string) *registry {
	p := NewAircraftRegistry().(*registry)
	p.dir = dir
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p
}

// faa answers for the FAA's server: with the download, or with a status when
// one is set, once hold is closed when there is one. It keeps the User-Agent of
// each request.
type faa struct {
	mu     sync.Mutex
	data   []byte
	status int
	hold   chan struct{}
	agents []string
}

func (f *faa) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.agents = append(f.agents, r.UserAgent())
	data, status, hold := f.data, f.status, f.hold
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():
			return
		}
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	_, _ = w.Write(data)
}

// asked is how often the download was asked for.
func (f *faa) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.agents)
}

// waitAsked waits for the nth request for the download.
func (f *faa) waitAsked(t *testing.T, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("request %d for the download", n), func() bool { return f.asked() >= n })
}

// eventually waits for ok, for less long than the session's web client waits
// for a server.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %s", what)
		}
	}
}

// registrySession is a session that reaches the server and whose
// configuration names the plugin's transformation.
func registrySession(t *testing.T, srv *faa) *plugintest.Session {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	tr := &config.Transformation{TTL: 1440}
	if err := tr.Split("Organization->FAA-Aircraft-Registry"); err != nil {
		t.Fatal(err)
	}
	sess.Config().Transformations["Organization->FAA-Aircraft-Registry"] = tr
	sess.Web().Handle(route, srv.ServeHTTP)
	return sess
}

// laterSession is another run over the database of the first, in which the
// organization is in scope. What the first asked is within the TTL when again
// is false, and is asked anew when it is true.
func laterSession(t *testing.T, first *plugintest.Session, srv *faa, orgent *dbt.Entity,
	again bool) *plugintest.Session {
	t.Helper()
	sess := registrySession(t, srv)
	sess.WrapDB(func(repository.Repository) repository.Repository { return first.DB() })
	sess.Scope().Add(orgent.Asset)
	if again {
		sess.TTL(0)
		tr := &config.Transformation{}
		_ = tr.Split("Organization->FAA-Aircraft-Registry")
		sess.Config().Transformations["Organization->FAA-Aircraft-Registry"] = tr
	}
	return sess
}

// record returns the last record of an aircraft, as a reader finds it.
func record(t *testing.T, sess *plugintest.Session, reg string) graph.AircraftInfo {
	t.Helper()
	ctx := context.Background()
	ents, err := sess.DB().FindEntitiesByContent(ctx, oam.Identifier, time.Time{}, 1,
		dbt.ContentFilters{"unique_id": graph.AircraftIdentifier + ":" + reg})
	if err != nil || len(ents) != 1 {
		t.Fatalf("%s is not stored: %v", reg, err)
	}
	found, err := graph.Aircraft(ctx, oamrepo.New(sess.DB(), sess.Config()), ents[0].ID)
	if err != nil || len(found) == 0 {
		t.Fatalf("%s has no record: %v", reg, err)
	}
	return found[0]
}

// ownOrg stores an organization that is in the scope.
func ownOrg(t *testing.T, sess *plugintest.Session, name string) *dbt.Entity {
	t.Helper()
	orgent := sess.Asset(t, &oamorg.Organization{ID: name, Name: name})
	sess.Scope().Add(orgent.Asset)
	return orgent
}

// look has the plugin look the organization up, and returns what it
// dispatched.
func look(t *testing.T, p *registry, sess *plugintest.Session, orgent *dbt.Entity) []string {
	t.Helper()
	d := &plugintest.Dispatcher{}
	if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, p.name+"-Handler"); err != nil {
		t.Fatal(err)
	}
	names := d.Names()
	slices.Sort(names)
	return names
}

// registrations returns the aircraft registrations the organization holds.
func registrations(sess *plugintest.Session, orgent *dbt.Entity) []string {
	var out []string
	for _, ent := range org.OrgIdentifiers(sess, orgent, graph.AircraftIdentifier) {
		out = append(out, ent.Asset.(*oamgen.Identifier).UniqueID)
	}
	slices.Sort(out)
	return out
}

func marked(p *registry, sess *plugintest.Session, orgent *dbt.Entity) bool {
	return support.AssetMonitoredWithinTTL(sess, orgent, p.source, time.Now().Add(-time.Hour))
}

// files returns the names of the files in the plugin's directory.
func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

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
				PropertyName: graph.AircraftProperty, PropertyValue: value, Source: info.Source}); err != nil {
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

// An aircraft the registry no longer lists for the organization is stored as
// formerly its own and not dispatched, and one it buys back is its own again.
func TestSoldAndBoughtBack(t *testing.T) {
	both := registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"}, row{reg: "0AC2", name: "ACME WIDGETS INC"})
	srv := &faa{data: both}
	first := registrySession(t, srv)
	acme := ownOrg(t, first, "Acme Widgets")
	look(t, newRegistry(t.TempDir()), first, acme)

	srv.data = registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"}, row{reg: "0AC2", name: "EXAMPLE HOLDINGS INC"})
	p := newRegistry(t.TempDir())
	if got := look(t, p, laterSession(t, first, srv, acme, true), acme); !slices.Equal(got,
		[]string{"aircraft_registration:N0AC1"}) {
		t.Errorf("after the sale: dispatched %v, want N0AC1", got)
	}
	want := graph.AircraftInfo{Registration: "N0AC2", Registrant: "Acme Widgets", Former: true, Source: p.source.Name}
	if got := record(t, first, "N0AC2"); got != want {
		t.Errorf("the aircraft that was sold: %+v, want %+v", got, want)
	}

	// what is stored again is what was stored first, which has to be the last record
	srv.data = both
	if got := look(t, newRegistry(t.TempDir()), laterSession(t, first, srv, acme, true), acme); len(got) != 2 {
		t.Errorf("after it was bought back: dispatched %v", got)
	}
	if got := record(t, first, "N0AC2"); got.Former || got.Registrant != "Acme Widgets" {
		t.Errorf("the aircraft that was bought back: %+v", got)
	}
}

// An aircraft one organization of the footprint sold to another is the
// buyer's, whichever of them is looked up first.
func TestSoldWithinTheFootprint(t *testing.T) {
	for _, sellerFirst := range []bool{true, false} {
		srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
		first := registrySession(t, srv)
		seller, buyer := ownOrg(t, first, "Acme Widgets"), ownOrg(t, first, "Example Holdings")
		look(t, newRegistry(t.TempDir()), first, seller)

		srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
		p := newRegistry(t.TempDir())
		later := laterSession(t, first, srv, seller, true)
		later.Scope().Add(buyer.Asset)
		order := []*dbt.Entity{seller, buyer}
		if !sellerFirst {
			slices.Reverse(order)
		}
		for _, o := range order {
			look(t, p, later, o)
		}
		if got := record(t, first, "N0AC1"); got.Former || got.Registrant != "Example Holdings" {
			t.Errorf("seller first = %v: the last record is %+v", sellerFirst, got)
		}
		if !marked(p, later, seller) || !marked(p, later, buyer) {
			t.Errorf("seller first = %v: an organization was not marked", sellerFirst)
		}
	}
}

// The buyer's record can come between the seller's aircraft being read and its
// sale being stored, when both are looked up at once: it stays the last.
func TestSoldWhileTheBuyerIsStored(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	seller, buyer := ownOrg(t, sess, "Acme Widgets"), ownOrg(t, sess, "Example Holdings")
	p := newRegistry(t.TempDir())
	look(t, p, sess, seller)

	e := &et.Event{Entity: seller, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	held, _ := p.held(e, seller, slog.Attr{})
	if len(held) != 1 {
		t.Fatalf("the seller holds %+v", held)
	}
	srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
	look(t, newRegistry(t.TempDir()), sess, buyer)
	if !p.sold(e, seller, held[0], slog.Attr{}) {
		t.Error("the sale is reported as not stored")
	}
	if got := record(t, sess, "N0AC1"); got.Former || got.Registrant != "Example Holdings" {
		t.Errorf("the last record is %+v", got)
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

// A download that fails is logged, leaves the organization to be asked again
// and is not tried again at once. Past the refresh time the registry is
// downloaded anew, and when that fails the older copy is used.
func TestFailedDownloadAndRefresh(t *testing.T) {
	srv := &faa{status: http.StatusServiceUnavailable, data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	var log bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&log, nil)))
	p := newRegistry(t.TempDir())
	clock := time.Now()
	p.now = func() time.Time { return clock }

	acme := ownOrg(t, sess, "Acme Widgets")
	for range 2 {
		if got := look(t, p, sess, acme); len(got) != 0 {
			t.Errorf("dispatched %v without the registry", got)
		}
	}
	if marked(p, sess, acme) || !strings.Contains(log.String(), "could not be read") {
		t.Error("a failed download was marked as asked, or not logged")
	}
	if srv.asked() != 1 || len(files(t, p.dir)) != 0 {
		t.Errorf("asked %d times, and left %v", srv.asked(), files(t, p.dir))
	}

	srv.status = 0
	clock = clock.Add(retryAfter)
	if got := look(t, p, sess, acme); len(got) != 1 || !marked(p, sess, acme) {
		t.Errorf("dispatched %v once the registry could be had", got)
	}

	// the refresh time passes
	clock = clock.Add(time.Duration(loadRules().RefreshDays) * 24 * time.Hour)
	srv.status = http.StatusServiceUnavailable
	other := registrySession(t, srv)
	if got := look(t, p, other, ownOrg(t, other, "Acme Widgets")); len(got) != 1 {
		t.Errorf("dispatched %v from the older copy", got)
	}
	srv.waitAsked(t, 3)
	idle(t, p)
	if got := look(t, p, other, ownOrg(t, other, "Example Holdings")); len(got) != 0 || srv.asked() != 3 {
		t.Errorf("dispatched %v, after %d requests", got, srv.asked())
	}
}

// idle waits until no download is under way.
func idle(t *testing.T, p *registry) {
	t.Helper()
	eventually(t, "end to the download", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running == nil
	})
}

// lookAside looks the organization up beside the test, and sends what was
// dispatched once the plugin returns.
func lookAside(t *testing.T, p *registry, sess *plugintest.Session, orgent *dbt.Entity) <-chan []string {
	done := make(chan []string, 1)
	go func() {
		d := &plugintest.Dispatcher{}
		if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, p.name+"-Handler"); err != nil {
			t.Error(err)
		}
		done <- d.Names()
	}()
	return done
}

// returned waits for a lookAside, for less long than the download's client
// would wait for its server.
func returned(t *testing.T, what string, done <-chan []string) []string {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(5 * time.Second):
		t.Fatalf("%s still waits", what)
		return nil
	}
}

// A copy past the refresh time does not answer while a newer one is on its way:
// the answer is trusted for the TTL, and a sale the older copy does not have
// would be hidden until then.
func TestOlderCopyDoesNotHideASale(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	p := newRegistry(t.TempDir())
	sess := registrySession(t, srv)
	if got := look(t, p, sess, ownOrg(t, sess, "Acme Widgets")); len(got) != 1 {
		t.Fatalf("dispatched %v", got)
	}

	// the aircraft was sold since, and the download takes a while
	p.now = func() time.Time { return time.Now().Add(time.Duration(loadRules().RefreshDays) * 24 * time.Hour) }
	srv.hold = make(chan struct{})
	srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
	var asking []<-chan []string
	for range 2 {
		s := registrySession(t, srv)
		asking = append(asking, lookAside(t, p, s, ownOrg(t, s, "Acme Widgets")))
	}
	srv.waitAsked(t, 2)
	eventually(t, "both sessions waiting", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 2
	})
	close(srv.hold)
	for _, done := range asking {
		if got := returned(t, "a session with an older copy", done); len(got) != 0 {
			t.Errorf("dispatched %v, which the new copy gives to another company", got)
		}
	}
	idle(t, p)
	if srv.asked() != 2 {
		t.Errorf("the registry was downloaded %d times, want once more", srv.asked())
	}
}

// failingEdges is a database that fails to read an entity's relations.
type failingEdges struct{ repository.Repository }

func (failingEdges) OutgoingEdges(context.Context, *dbt.Entity, time.Time, ...string) ([]*dbt.Edge, error) {
	return nil, errors.New("the database did not answer in time")
}

// An organization whose stored aircraft cannot be read is asked about again:
// one of them may be sold, which was not looked at.
func TestUnreadAircraftLeaveTheOrganizationUnmarked(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})}
	p := newRegistry(t.TempDir())
	sess := registrySession(t, srv)
	orgent := ownOrg(t, sess, "Acme Widgets")
	db := sess.DB()
	sess.WrapDB(func(r repository.Repository) repository.Repository { return failingEdges{r} })
	look(t, p, sess, orgent)
	sess.WrapDB(func(repository.Repository) repository.Repository { return db })
	if marked(p, sess, orgent) {
		t.Error("the organization is marked as asked, though its aircraft were not read")
	}
	look(t, p, sess, orgent)
	if !marked(p, sess, orgent) {
		t.Error("the organization is not marked once they were")
	}
}

// Without the registry, an organization's stored aircraft are still sent on.
func TestStoredAircraftWithoutTheRegistry(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	orgent := ownOrg(t, sess, "Acme Widgets")
	stored := look(t, newRegistry(t.TempDir()), sess, orgent)

	srv = &faa{status: http.StatusServiceUnavailable}
	later := laterSession(t, sess, srv, orgent, true)
	if got := look(t, newRegistry(t.TempDir()), later, orgent); len(got) != 1 || !slices.Equal(got, stored) {
		t.Errorf("dispatched %v without the registry, want %v", got, stored)
	}
}

// Without a copy a session waits for the download for as long as it lives, and
// the download goes on for the others when the one that started it ends.
func TestDownloadOutlivesItsSession(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"}), hold: make(chan struct{})}
	p := newRegistry(t.TempDir())
	first, second := registrySession(t, srv), registrySession(t, srv)
	started := lookAside(t, p, first, ownOrg(t, first, "Acme Widgets"))
	srv.waitAsked(t, 1)
	waiting := lookAside(t, p, second, ownOrg(t, second, "Acme Widgets"))
	eventually(t, "second session waiting", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 2
	})

	first.Kill()
	if got := returned(t, "the session that was killed", started); len(got) != 0 {
		t.Errorf("the session that was killed dispatched %v", got)
	}
	eventually(t, "end to the first session's share", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 1
	})
	close(srv.hold)
	if got := returned(t, "the second session", waiting); len(got) != 1 {
		t.Errorf("the second session dispatched %v", got)
	}
	idle(t, p)
	if srv.asked() != 1 {
		t.Errorf("the registry was downloaded %d times", srv.asked())
	}
}

// A download no session waits for any more is given up, which is no failure of
// the server's: the next session starts it again.
func TestAbandonedDownload(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"}), hold: make(chan struct{})}
	p := newRegistry(t.TempDir())
	first := registrySession(t, srv)
	started := lookAside(t, p, first, ownOrg(t, first, "Acme Widgets"))
	srv.waitAsked(t, 1)
	first.Kill()
	returned(t, "the session that was killed", started)
	idle(t, p)

	srv.hold = nil
	second := registrySession(t, srv)
	if got := look(t, p, second, ownOrg(t, second, "Acme Widgets")); len(got) != 1 || srv.asked() != 2 {
		t.Errorf("dispatched %v after %d requests", got, srv.asked())
	}
}

// A download laid out another way is reported, not misread.
func TestChangedLayout(t *testing.T) {
	company := row{name: "ACME WIDGETS INC"}.String()
	for what, tables := range map[string]map[string]string{
		"no master table":    {"ACFTREF.txt": referenceTable},
		"no reference table": {"MASTER.txt": masterHeader + company},
		"an empty table":     {"ACFTREF.txt": referenceTable, "MASTER.txt": ""},
		"a renamed column": {"ACFTREF.txt": referenceTable,
			"MASTER.txt": strings.Replace(masterHeader, "TYPE REGISTRANT", "OWNER KIND", 1) + company},
		"another column in the rows": {"ACFTREF.txt": referenceTable,
			"MASTER.txt": masterHeader + "NEW," + company},
	} {
		data := zipOf(t, tables)
		if kept, _, err := readRegistry(bytes.NewReader(data), int64(len(data)), time.Now()); err == nil {
			t.Errorf("%s: kept %+v", what, kept)
		}
	}
	if _, _, err := readRegistry(strings.NewReader("not a zip"), 9, time.Now()); err == nil {
		t.Error("what is no archive was read")
	}
}
