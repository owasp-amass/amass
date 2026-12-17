// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wikidata

import (
	"context"
	"io"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An entity's headquarters statement gives its coordinates with their
// precision, and the city it names.
const hqResponse = `{
  "head": {"vars": ["item","itemLabel","iso","website","hqlat","hqlon","hqprec","hqstreet","hqcityLabel"]},
  "results": {"bindings": [
    {
      "item":       {"type":"uri","value":"http://www.wikidata.org/entity/Q100005"},
      "itemLabel":  {"type":"literal","value":"Acme Example"},
      "iso":        {"type":"literal","value":"US"},
      "website":    {"type":"uri","value":"https://www.acme.example/"},
      "hqlat":      {"type":"literal","value":"43.1"},
      "hqlon":      {"type":"literal","value":"-75.2"},
      "hqprec":     {"type":"literal","value":"0.0001"},
      "hqcityLabel":{"type":"literal","value":"Anytown"}
    }
  ]}
}`

func TestParseSPARQLHeadquarters(t *testing.T) {
	cs, err := parseSPARQL([]byte(hqResponse))
	if err != nil || len(cs) != 1 {
		t.Fatalf("%+v, %v", cs, err)
	}
	h := cs[0].HQ
	if !h.HasPosition || h.Lat != 43.1 || h.Lon != -75.2 || h.City != "Anytown" || h.Street != "" {
		t.Fatalf("headquarters %+v", h)
	}
	// a precision of 0.0001 degrees is about 11 meters
	if u := h.uncertainty(); math.Abs(u-11.132) > 0.01 {
		t.Errorf("uncertainty %v", u)
	}
	if (headquarters{}).uncertainty() != 0 {
		t.Error("no precision is no uncertainty")
	}
	if !strings.Contains(buildQuery("acme.example"), "p:P159") {
		t.Error("the query does not read the headquarters")
	}
}

// Headquarters given only as a position are stored as the organization's
// hq_location, with the uncertainty Wikidata's precision gives.
func TestStoreHeadquartersPosition(t *testing.T) {
	sess := plugintest.NewSession(t)
	w := NewWikidata().(*wikidata)
	w.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme", Name: "Acme Example"})
	c := company{HQ: headquarters{HasPosition: true, Lat: 43.1, Lon: -75.2, Precision: 0.0001}}
	c.Country = "US"
	w.storeHeadquarters(&et.Event{Entity: orgent, Session: sess}, orgent, c)

	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "hq_location")
	if err != nil || len(edges) != 1 {
		t.Fatalf("hq_location edges %v, %v", edges, err)
	}
	ent, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := ent.Asset.(*contact.GeoLocation)
	if !ok || g.Latitude != 43.1 || g.Longitude != -75.2 || math.Abs(g.Uncertainty-11.132) > 0.01 {
		t.Errorf("position %+v", ent.Asset)
	}

	// nothing to store: no position and no street address
	other := sess.Asset(t, &oamorg.Organization{ID: "other", Name: "Acme Other"})
	w.storeHeadquarters(&et.Event{Entity: other, Session: sess}, other, company{})
	if edges, _ := sess.DB().OutgoingEdges(ctx, other, time.Time{}); len(edges) != 0 {
		t.Errorf("edges %v", edges)
	}
}
