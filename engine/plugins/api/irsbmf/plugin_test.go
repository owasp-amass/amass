// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package irsbmf

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

const route = "GET www.irs.gov/pub/irs-soi/eo_ny.csv"

const header = "EIN,NAME,ICO,STREET,CITY,STATE,ZIP,GROUP,SUBSECTION,AFFILIATION,CLASSIFICATION,RULING," +
	"DEDUCTIBILITY,FOUNDATION,ACTIVITY,ORGANIZATION,STATUS,TAX_PERIOD,ASSET_CD,INCOME_CD,FILING_REQ_CD," +
	"PF_FILING_REQ_CD,ACCT_PD,ASSET_AMT,INCOME_AMT,REVENUE_AMT,NTEE_CD,SORT_NAME\n"

// row is a made-up organization in the file's layout.
func row(ein, name, street, zip string) string {
	return fmt.Sprintf("%s,%s,,%s,ANYTOWN,NY,%s,0000,03,3,1000,201001,1,15,000000000,1,01,202312,0,0,01,0,12,"+
		",,,B20,\n", ein, name, street, zip)
}

func irsSession(t *testing.T, file string) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	asked := 0
	sess.Web().Handle(route, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = io.WriteString(w, file)
	})

	p := NewIRSBMF().(*plugin)
	p.dir = t.TempDir()
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

// anytown is a made-up New York address.
func anytown(t *testing.T, sess *plugintest.Session) *dbt.Entity {
	t.Helper()
	return sess.Asset(t, &contact.StreetAddress{Address: "100 MAIN ST, ANYTOWN, NY 13500, US",
		BuildingNumber: "100", StreetName: "MAIN ST", City: "ANYTOWN", Province: "NY", PostalCode: "13500",
		Country: "US"})
}

// orgs returns the organizations tied to the address through a
// ContactRecord, by lowercase name.
func orgs(t *testing.T, sess *plugintest.Session, addr *dbt.Entity) map[string]*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	out := map[string]*dbt.Entity{}
	edges, _ := sess.DB().IncomingEdges(ctx, addr, time.Time{}, "street_address")
	for _, edge := range edges {
		cr, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		oe, _ := sess.DB().OutgoingEdges(ctx, cr, time.Time{}, "organization")
		for _, o := range oe {
			ent, err := sess.DB().FindEntityById(ctx, o.ToEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			if org, ok := ent.Asset.(*oamorg.Organization); ok {
				out[strings.ToLower(org.Name)] = ent
			}
		}
	}
	return out
}

// An organization registered at the address is stored with its EIN; one
// in a suite, one next door and one at the same street line in another ZIP
// code are not. The state's file is downloaded once.
func TestOrganizationsRegisteredAtTheAddress(t *testing.T) {
	file := header +
		row("990000001", "ACME COMMUNITY FUND", "100 MAIN STREET", "13500-1234") +
		row("990000002", "ACME TENANT FUND", "100 MAIN ST STE 200", "13500") +
		row("990000003", "ACME NEXT DOOR FUND", "102 MAIN ST", "13500") +
		row("990000004", "ACME FARAWAY FUND", "100 MAIN ST", "13600")
	p, sess, asked := irsSession(t, file)
	addr := anytown(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	found := orgs(t, sess, addr)
	if len(found) != 1 || found["acme community fund"] == nil {
		t.Fatalf("organizations at the address: %v", found)
	}

	ctx := context.Background()
	// the organization's name and jurisdiction claims are id edges too
	ids, err := sess.DB().OutgoingEdges(ctx, found["acme community fund"], time.Time{}, "id")
	if err != nil {
		t.Fatal(err)
	}
	ein := false
	for _, edge := range ids {
		ent, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		if id, ok := ent.Asset.(*oamgen.Identifier); ok && id.UniqueID == "EIN:99-0000001" {
			ein = true
		}
	}
	if !ein {
		t.Errorf("no EIN among the organization's %d identifiers", len(ids))
	}

	second := sess.Asset(t, &contact.StreetAddress{Address: "102 MAIN ST, ANYTOWN, NY 13500, US",
		BuildingNumber: "102", StreetName: "MAIN ST", City: "ANYTOWN", Province: "NY", PostalCode: "13500",
		Country: "US"})
	_ = p.check(&et.Event{Entity: second, Session: sess, Dispatcher: &plugintest.Dispatcher{}})
	if *asked != 1 {
		t.Errorf("the state's file was asked for %d times", *asked)
	}
}

// An address that more organizations list than any one place holds is
// reported as shared, and none of them is stored.
func TestSharedAddressStoresNone(t *testing.T) {
	file := header
	for i := 0; i <= maxAtAddress; i++ {
		file += row(fmt.Sprintf("9900001%02d", i), fmt.Sprintf("ACME FUND %d", i), "100 MAIN ST", "13500")
	}
	p, sess, _ := irsSession(t, file)
	addr := anytown(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if found := orgs(t, sess, addr); len(found) != 0 {
		t.Errorf("organizations stored at a shared address: %d", len(found))
	}
}

// Only US addresses with a state, a ZIP code, a number and a street are
// looked up, in their state's file.
func TestWhichFile(t *testing.T) {
	for _, tc := range []struct {
		loc  contact.StreetAddress
		want string
	}{
		{contact.StreetAddress{Province: "NY", Country: "US"}, "ny"},
		{contact.StreetAddress{Province: "dc", Country: "US"}, "dc"},
		{contact.StreetAddress{Province: "", Country: "PR"}, "pr"},
		{contact.StreetAddress{Province: "ZZ", Country: "US"}, ""},
		{contact.StreetAddress{Province: "GU", Country: "US"}, ""},
		{contact.StreetAddress{Province: "ON", Country: "CA"}, ""},
	} {
		if got := stateCode(&tc.loc); got != tc.want {
			t.Errorf("%+v: %q", tc.loc, got)
		}
	}
	for zip, want := range map[string]string{"13500": "13500", "13500-1234": "13500", "1350": "", "A1350": ""} {
		if got := zip5(zip); got != want {
			t.Errorf("%q: %q", zip, got)
		}
	}
}

// A file whose layout has changed is reported, not misread.
func TestFileWithoutTheColumns(t *testing.T) {
	if _, err := readFile(strings.NewReader("EIN,NAME\n990000001,ACME\n")); err == nil {
		t.Error("a file without its address columns was read")
	}
}
