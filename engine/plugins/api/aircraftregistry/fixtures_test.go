// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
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
