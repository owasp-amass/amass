// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package peeringdb

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// A network's facilities are stored as the AS's facility records: each with
// its street address at PeeringDB's position, and its operator. The
// operator record stays the AS's contact.
func TestCheckStoresTheFacilities(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	web := sess.Web()
	web.Handle("GET www.peeringdb.com/api/net", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("asn") == "64500" {
			_, _ = io.WriteString(w, `{"data":[{"id":11,"org_id":2,"asn":64500,"name":"Utica Products Net"}],"meta":{}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[],"meta":{}}`)
	})
	web.Reply("GET www.peeringdb.com/api/org/2", http.StatusOK, `{"data":[{"id":2,"name":"Utica Products",`+
		`"country":"US"}],"meta":{}}`)
	var asked string
	web.Handle("GET www.peeringdb.com/api/netfac", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("net_id") != "11" {
			_, _ = io.WriteString(w, `{"data":[],"meta":{}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"net_id":11,"fac_id":7},{"net_id":11,"fac_id":8},`+
			`{"net_id":11,"fac_id":7}],"meta":{}}`)
	})
	web.Handle("GET www.peeringdb.com/api/fac", func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query().Get("id__in")
		_, _ = io.WriteString(w, `{"data":[`+
			`{"id":7,"name":"Acme Example DC1","org_name":"Acme Example Data Centers","address1":"100 Main Street",`+
			`"city":"Anytown","state":"NY","zipcode":"13500","country":"US","latitude":43.1,"longitude":-75.2},`+
			`{"id":8,"name":"Acme Example DC2","org_name":"Acme Example Data Centers","country":"US",`+
			`"latitude":null,"longitude":null}],"meta":{}}`)
	})

	p := NewPeeringDB().(*peeringDB)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	as := sess.Asset(t, &oamnet.AutonomousSystem{Number: 64500})
	if err := p.check(&et.Event{Entity: as, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	if asked != "7,8" {
		t.Errorf("facilities asked for %q, want 7,8 once each", asked)
	}
	facs := targets(t, sess, as, "facility")
	if len(facs) != 2 {
		t.Fatalf("facility records %v; requests %v", facs, web.Requests())
	}
	var dc1 *oamcon.ContactRecord
	for _, f := range facs {
		if cr := f.Asset.(*oamcon.ContactRecord); cr.DiscoveredAt == "https://www.peeringdb.com/fac/7" {
			dc1 = cr
			orgs := targets(t, sess, f, "organization")
			if len(orgs) != 1 || !strings.EqualFold(orgs[0].Asset.(*oamorg.Organization).Name,
				"Acme Example Data Centers") {
				t.Errorf("the facility's operator = %v", orgs)
			}
			addrs := targets(t, sess, f, "street_address")
			if len(addrs) != 1 {
				t.Fatalf("the facility's address = %v", addrs)
			}
			g := support.GeoLocationOf(context.Background(), sess, addrs[0])
			if g == nil || g.Latitude != 43.1 || g.Longitude != -75.2 {
				t.Errorf("the facility's position = %+v", g)
			}
		}
	}
	if dc1 == nil {
		t.Error("the first facility's record is missing")
	}
	if crs := targets(t, sess, as, "contact"); len(crs) != 1 ||
		crs[0].Asset.(*oamcon.ContactRecord).DiscoveredAt != "https://www.peeringdb.com/org/2" {
		t.Errorf("the operator record = %v", crs)
	}
}
