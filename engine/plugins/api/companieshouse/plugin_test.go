// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package companieshouse

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

const route = "GET api.company-information.service.gov.uk/advanced-search/companies"

// office is a made-up company and its registered office.
func office(name, number, line1, line2, postcode string) map[string]any {
	return map[string]any{"company_name": name, "company_number": number, "company_status": "active",
		"date_of_creation": "2020-01-02", "registered_office_address": map[string]any{
			"address_line_1": line1, "address_line_2": line2, "locality": "Anytown", "postal_code": postcode}}
}

func answer(companies ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"items": companies, "hits": "1", "kind": "search#advanced-search"})
	return string(b)
}

// chSession serves the search, saying what it was asked and with which key.
func chSession(t *testing.T, body string, withKey bool) (*plugin, *plugintest.Session, *[]*http.Request) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	if withKey {
		sess.Config().DataSrcConfigs = &config.DataSourceConfig{Datasources: []*config.DataSource{
			{Name: "Companies-House", Creds: map[string]*config.Credentials{"default": {Apikey: "test-key"}}},
		}}
	}
	var asked []*http.Request
	sess.Web().Handle(route, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r)
		if user, pass, ok := r.BasicAuth(); !ok || user != "test-key" || pass != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if body == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	})

	p := NewCompaniesHouse().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

// highStreet is a made-up UK address.
func highStreet(t *testing.T, sess *plugintest.Session) *dbt.Entity {
	t.Helper()
	return sess.Asset(t, &contact.StreetAddress{Address: "10 HIGH STREET, ANYTOWN, ZZ1 1ZZ, GB",
		BuildingNumber: "10", StreetName: "HIGH STREET", City: "ANYTOWN", PostalCode: "ZZ1 1ZZ", Country: "GB"})
}

// orgs returns the organizations tied to the address through a
// ContactRecord, by lowercase name.
func orgs(t *testing.T, sess *plugintest.Session, addr *dbt.Entity) map[string]*oamorg.Organization {
	t.Helper()
	ctx := context.Background()
	out := map[string]*oamorg.Organization{}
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
				out[strings.ToLower(org.Name)] = org
			}
		}
	}
	return out
}

// A company whose registered office is the address is stored; one in a
// flat of the building, one next door and one at another postcode are not.
// The key is sent as basic authentication.
func TestCompaniesRegisteredAtTheAddress(t *testing.T) {
	p, sess, asked := chSession(t, answer(
		office("ACME WIDGETS LIMITED", "00000001", "10 High Street", "", "ZZ1 1ZZ"),
		office("ACME FLAT LIMITED", "00000002", "Flat 2", "10 High Street", "ZZ1 1ZZ"),
		office("ACME NEXT DOOR LIMITED", "00000003", "12 High Street", "", "ZZ1 1ZZ"),
		office("ACME ELSEWHERE LIMITED", "00000004", "10 High Street", "", "ZZ9 9ZZ"),
	), true)
	addr := highStreet(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	if len(*asked) != 1 {
		t.Fatalf("asked %d times", len(*asked))
	}
	q := (*asked)[0].URL.Query()
	if q.Get("location") != "ZZ1 1ZZ" || q.Get("company_status") != "active" {
		t.Errorf("asked %v", q)
	}

	found := orgs(t, sess, addr)
	// the stored name drops the legal form ("Limited"), as CreateOrgAsset keeps names
	if len(found) != 1 || found["acme widgets"] == nil {
		t.Fatalf("organizations at the address: %v", found)
	}
}

// An address that more companies use than any one place holds is reported
// as shared, and none of them is stored.
func TestSharedRegisteredOffice(t *testing.T) {
	var many []map[string]any
	for i := 0; i <= maxAtAddress; i++ {
		many = append(many, office("ACME FORMATION "+strings.Repeat("X", i+1), "0000010"+string(rune('0'+i%10)),
			"10 High Street", "", "ZZ1 1ZZ"))
	}
	p, sess, _ := chSession(t, answer(many...), true)
	addr := highStreet(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if found := orgs(t, sess, addr); len(found) != 0 {
		t.Errorf("companies stored at a shared address: %d", len(found))
	}
}

// Without a key nothing is asked; a postcode with no companies is answered
// 404, which is no error.
func TestWithoutAKeyAndWithNoCompanies(t *testing.T) {
	p, sess, asked := chSession(t, answer(), false)
	addr := highStreet(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 0 {
		t.Errorf("asked %d times without a key", len(*asked))
	}

	p, sess, asked = chSession(t, "", true)
	addr = highStreet(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 1 || len(orgs(t, sess, addr)) != 0 {
		t.Errorf("asked %d times; stored %v", len(*asked), orgs(t, sess, addr))
	}
}
