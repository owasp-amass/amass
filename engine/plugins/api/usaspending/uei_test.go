// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usaspending

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamfin "github.com/owasp-amass/open-asset-model/financial"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// A university system's research foundation holds every campus's award
// registration under its own legal name; each campus has its own UEI.
const (
	foundationName = "EXAMPLE STATE RESEARCH FOUNDATION"
	campusUEI      = "CAMPUSUEI001"
	siblingUEI     = "CAMPUSUEI002"
	foundationUEI  = "FOUNDATION01"
)

// foundationRows are contract awards under the foundation's legal name: one
// to the foundation's own registration and one to each of two campuses.
var foundationRows = `{"results":[
  {"Award ID":"F-1","Recipient Name":"` + foundationName + `","Recipient UEI":"` + foundationUEI + `",
   "recipient_id":"f0f0-P","Award Amount":1000,"Awarding Agency":"Department of Education",
   "generated_internal_id":"F-1"},
  {"Award ID":"C-1","Recipient Name":"` + foundationName + `","Recipient UEI":"` + campusUEI + `",
   "recipient_id":"c1c1-C","Award Amount":250000,"Awarding Agency":"Department of Defense",
   "generated_internal_id":"C-1"},
  {"Award ID":"S-1","Recipient Name":"` + foundationName + `","Recipient UEI":"` + siblingUEI + `",
   "recipient_id":"c2c2-C","Award Amount":7000,"Awarding Agency":"Department of Energy",
   "generated_internal_id":"S-1"}
],"page_metadata":{"hasNext":false}}`

// foundationSession answers the foundation's contract awards to a search for
// any of the UEIs or the foundation's name, and the campus's recipient
// profile, which names the foundation as its parent.
func foundationSession(t *testing.T) (*usaspending, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Web().Handle("POST api.usaspending.gov/api/v2/search/spending_by_award/", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Filters struct {
				RecipientSearchText []string `json:"recipient_search_text"`
				AwardTypeCodes      []string `json:"award_type_codes"`
			} `json:"filters"`
		}
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &req) != nil || len(req.Filters.RecipientSearchText) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Filters.RecipientSearchText[0] {
		case campusUEI, foundationUEI, "example state research foundation":
		default:
			_, _ = io.WriteString(w, `{"results":[],"page_metadata":{"hasNext":false}}`)
			return
		}
		if slices.Contains(req.Filters.AwardTypeCodes, "A") {
			_, _ = io.WriteString(w, foundationRows)
			return
		}
		_, _ = io.WriteString(w, `{"results":[],"page_metadata":{"hasNext":false}}`)
	})
	sess.Web().Reply("GET api.usaspending.gov/api/v2/recipient/c1c1-C/", http.StatusOK,
		`{"uei":"`+campusUEI+`","parent_uei":"`+foundationUEI+`","parent_name":"`+foundationName+`"}`)

	u := NewUSASpending().(*usaspending)
	u.rlimit = rate.NewLimiter(rate.Inf, 1)
	u.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	u.awards = &awards{name: u.name + "-Awards-Handler", plugin: u}
	u.ueis = &ueiAwards{name: u.ueiSource().Name, plugin: u}
	return u, sess
}

func transferIDs(d *plugintest.Dispatcher) []string {
	var out []string
	for _, ev := range d.Events() {
		if f, ok := ev.Entity.Asset.(*oamfin.FundsTransfer); ok {
			out = append(out, f.ID)
		}
	}
	slices.Sort(out)
	return out
}

func identifierEvents(d *plugintest.Dispatcher) []*dbt.Entity {
	var out []*dbt.Entity
	for _, ev := range d.Events() {
		if _, ok := ev.Entity.Asset.(*oamgen.Identifier); ok {
			out = append(out, ev.Entity)
		}
	}
	return out
}

// A campus whose UEI another source stored receives the awards made under
// that UEI, though they carry the foundation's legal name, and not its
// siblings'; the foundation is stored as its parent, and the foundation's
// name is not stored on the campus.
func TestUEIAwardsFindAwardsUnderAnotherLegalName(t *testing.T) {
	u, sess := foundationSession(t)
	campus := sess.Asset(t, &oamorg.Organization{ID: "campus:test", Name: "example state college"})
	sess.Scope().Add(campus.Asset)
	grants := &et.Source{Name: "NIH-RePORTER", Confidence: 80}
	ident, err := org.CreateOrgIdentifier(sess, campus, org.UEIIdentifier, campusUEI, grants)
	if err != nil {
		t.Fatal(err)
	}

	d := &plugintest.Dispatcher{}
	if err := u.ueis.check(&et.Event{Entity: ident, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	if got := transferIDs(d); !slices.Equal(got, []string{"C-1"}) {
		t.Errorf("transfers = %v, want only the campus's award", got)
	}

	parents := subsidiaryParents(t, sess, campus)
	if len(parents) != 1 {
		t.Fatalf("parents = %v", parents)
	}
	if found, err := org.FindOrgByUEI(sess, foundationUEI, u.source); err != nil || found.ID != parents[0].ID {
		t.Errorf("the parent does not hold the foundation's UEI: %v", err)
	}
	if stored, err := sess.DB().FindEntityById(context.Background(), campus.ID); err != nil ||
		stored.Asset.(*oamorg.Organization).Name != "example state college" {
		t.Errorf("the campus's name changed: %v", err)
	}
	if ueis := org.OrgIdentifiers(sess, campus, org.UEIIdentifier); len(ueis) != 1 {
		t.Errorf("the campus holds UEIs %v", ueis)
	}

	// The UEI is monitored: no second search within the TTL.
	sent := len(sess.Web().Requests())
	if err := u.ueis.check(&et.Event{Entity: ident, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if len(sess.Web().Requests()) != sent {
		t.Error("the awards were searched again within the TTL")
	}
}

// An Identifier of another type, or one no organization holds, is not
// searched.
func TestUEIAwardsIgnoreOtherIdentifiers(t *testing.T) {
	u, sess := foundationSession(t)
	orgent := sess.Asset(t, &oamorg.Organization{ID: "campus:test", Name: "example state college"})
	lei, err := org.CreateOrgIdentifier(sess, orgent, oamgen.LEICode, campusUEI, u.source)
	if err != nil {
		t.Fatal(err)
	}
	orphan := sess.Asset(t, &oamgen.Identifier{UniqueID: "uei:" + siblingUEI, ID: siblingUEI, Type: org.UEIIdentifier})

	for _, ident := range []*dbt.Entity{lei, orphan} {
		if err := u.ueis.check(&et.Event{Entity: ident, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}
	if reqs := sess.Web().Requests(); len(reqs) != 0 {
		t.Errorf("requests = %v", reqs)
	}
}

// An organization with a known UEI receives only the awards made under it
// from a search by its name: the foundation, whose name every campus's
// awards carry, keeps only its own.
func TestAwardsKnownUEIBindsTheNameSearch(t *testing.T) {
	u, sess := foundationSession(t)
	foundation := sess.Asset(t, &oamorg.Organization{ID: "foundation:test", Name: "example state research foundation"})
	sess.Scope().Add(foundation.Asset)
	if _, err := org.CreateOrgIdentifier(sess, foundation, org.UEIIdentifier, foundationUEI, u.source); err != nil {
		t.Fatal(err)
	}

	d := &plugintest.Dispatcher{}
	if err := u.awards.check(&et.Event{Entity: foundation, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	if got := transferIDs(d); !slices.Equal(got, []string{"F-1"}) {
		t.Errorf("transfers = %v, want only the foundation's own award", got)
	}
	if ueis := org.OrgIdentifiers(sess, foundation, org.UEIIdentifier); len(ueis) != 1 {
		t.Errorf("the foundation holds UEIs %v", ueis)
	}
}
