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
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// parentSession answers one contract award for Acme Widgets with its
// recipient ID, and the recipient profile given.
func parentSession(t *testing.T, profile string) (*usaspending, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Web().Handle("POST api.usaspending.gov/api/v2/search/spending_by_award/", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Filters struct {
				AwardTypeCodes []string `json:"award_type_codes"`
			} `json:"filters"`
			Fields []string `json:"fields"`
		}
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &req) != nil || !slices.Contains(req.Fields, "recipient_id") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if slices.Contains(req.Filters.AwardTypeCodes, "A") {
			_, _ = io.WriteString(w, `{"results":[{"Award ID":"C-1","Recipient Name":"ACME WIDGETS, INC.",`+
				`"Recipient UEI":"ACMEUEI12345","recipient_id":"0a1b2c3d-C","Award Amount":250000,`+
				`"Awarding Agency":"Department of Energy","Start Date":"2023-04-01","generated_internal_id":"CONT_AWD_C-1"}],`+
				`"page_metadata":{"hasNext":false}}`)
			return
		}
		_, _ = io.WriteString(w, `{"results":[],"page_metadata":{"hasNext":false}}`)
	})
	sess.Web().Reply("GET api.usaspending.gov/api/v2/recipient/0a1b2c3d-C/", http.StatusOK, profile)

	u := NewUSASpending().(*usaspending)
	u.rlimit = rate.NewLimiter(rate.Inf, 1)
	u.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	u.awards = &awards{name: u.name + "-Awards-Handler", plugin: u}
	return u, sess
}

func subsidiaryParents(t *testing.T, sess *plugintest.Session, child *dbt.Entity) []*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	edges, _ := sess.DB().IncomingEdges(ctx, child, time.Time{}, "subsidiary")
	var out []*dbt.Entity
	for _, e := range edges {
		if ent, err := sess.DB().FindEntityById(ctx, e.FromEntity.ID); err == nil {
			out = append(out, ent)
		}
	}
	return out
}

// The recipient's SAM parent is stored as the registry states it: the
// parent Organization, with its UEI, --subsidiary--> the recipient, and the
// parent is dispatched.
func TestAwardsStoreTheRecipientsParent(t *testing.T) {
	u, sess := parentSession(t, `{"uei":"ACMEUEI12345","parent_uei":"ACMEPARENT01","parent_name":"ACME HOLDINGS INC"}`)
	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: semantics.OrgNameKey("Acme Widgets, Inc.")})
	sess.Scope().Add(orgent.Asset)

	d := &plugintest.Dispatcher{}
	if err := u.awards.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}

	parents := subsidiaryParents(t, sess, orgent)
	if len(parents) != 1 {
		t.Fatalf("parents = %v", parents)
	}
	if found, err := org.FindOrgByUEI(sess, "ACMEPARENT01", u.source); err != nil || found.ID != parents[0].ID {
		t.Errorf("the parent does not hold its UEI: %v", err)
	}
	if !slices.ContainsFunc(d.Names(), func(n string) bool { return strings.Contains(n, "acme holdings") }) {
		t.Errorf("dispatched %v, want the parent", d.Names())
	}
}

// A parent already recorded with its UEI is reused, and a profile naming the
// recipient as its own parent, or another recipient, stores nothing.
func TestAwardsRecipientParentEdges(t *testing.T) {
	u, sess := parentSession(t, `{"uei":"ACMEUEI12345","parent_uei":"ACMEPARENT01","parent_name":"Acme Holdings"}`)
	existing := sess.Asset(t, &oamorg.Organization{ID: "holdings:test", Name: "acme group"})
	if _, err := org.CreateOrgIdentifier(sess, existing, org.UEIIdentifier, "ACMEPARENT01", u.source); err != nil {
		t.Fatal(err)
	}
	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: semantics.OrgNameKey("Acme Widgets, Inc.")})
	if err := u.awards.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if parents := subsidiaryParents(t, sess, orgent); len(parents) != 1 || parents[0].ID != existing.ID {
		t.Errorf("parents = %v, want the existing record", parents)
	}

	for _, profile := range []string{
		`{"uei":"ACMEUEI12345","parent_uei":"ACMEUEI12345","parent_name":"ACME WIDGETS INC"}`,
		`{"uei":"OTHERUEI0001","parent_uei":"ACMEPARENT01","parent_name":"ACME HOLDINGS INC"}`,
	} {
		u, sess := parentSession(t, profile)
		orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: semantics.OrgNameKey("Acme Widgets, Inc.")})
		if err := u.awards.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
		if parents := subsidiaryParents(t, sess, orgent); len(parents) != 0 {
			t.Errorf("profile %s stored parents %v", profile, parents)
		}
	}
}
