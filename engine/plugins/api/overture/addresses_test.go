// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

const addressesURL = "https://stac.overturemaps.org/files/addresses-00000.parquet"

// addressSchema is the part of Overture's address schema the collector
// reads, with a field it does not read (unit).
var addressSchema = arrow.NewSchema([]arrow.Field{
	{Name: "id", Type: arrow.BinaryTypes.String},
	{Name: "country", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "postcode", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "street", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "number", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "unit", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "postal_city", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "address_levels", Type: arrow.ListOf(arrow.StructOf(
		arrow.Field{Name: "value", Type: arrow.BinaryTypes.String, Nullable: true},
	)), Nullable: true},
	{Name: "bbox", Type: arrow.StructOf(
		arrow.Field{Name: "xmin", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "xmax", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "ymin", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "ymax", Type: arrow.PrimitiveTypes.Float32},
	)},
}, nil)

// Made-up address points: one about 20 m from the photo, one about 300 m
// away, one with no number beside the photo, and one far away in a row
// group of its own.
const addressesJSON = `[
{"id":"a1","country":"CA","postcode":"A1A 1A1","street":"Main Street","number":"12","unit":"Suite 4",
 "address_levels":[{"value":"ON"},{"value":"Anytown"}],
 "bbox":{"xmin":-75.25,"xmax":-75.25,"ymin":45.5002,"ymax":45.5002}},
{"id":"a2","country":"CA","postcode":"A1A 1A1","street":"Main Street","number":"40",
 "address_levels":[{"value":"ON"},{"value":"Anytown"}],
 "bbox":{"xmin":-75.25,"xmax":-75.25,"ymin":45.503,"ymax":45.503}},
{"id":"a3","country":"CA","street":"Main Street",
 "address_levels":[{"value":"ON"},{"value":"Anytown"}],
 "bbox":{"xmin":-75.25,"xmax":-75.25,"ymin":45.5,"ymax":45.5}},
{"id":"a4","country":"CA","postcode":"B2B 2B2","street":"Side Road","number":"7",
 "address_levels":[{"value":"BC"},{"value":"Othertown"}],
 "bbox":{"xmin":-123.1,"xmax":-123.1,"ymin":49.2,"ymax":49.2}}
]`

func addressesFile(t *testing.T) []byte {
	t.Helper()
	rec, _, err := array.RecordFromJSON(memory.DefaultAllocator, addressSchema, strings.NewReader(addressesJSON))
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Release()
	tbl := array.NewTableFromRecords(addressSchema, []arrow.RecordBatch{rec})
	defer tbl.Release()

	var buf bytes.Buffer
	props := parquet.NewWriterProperties(parquet.WithStats(true))
	if err := pqarrow.WriteTable(tbl, &buf, 3, props, pqarrow.DefaultWriterProps()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func addressesSession(t *testing.T) (*plugin, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)

	data := addressesFile(t)
	web := sess.Web()
	web.Reply("GET stac.overturemaps.org/catalog.json", http.StatusOK, `{"latest":"2026-11-18.0","links":[]}`)
	web.Reply("GET stac.overturemaps.org/2026-11-18.0/addresses/address/collection.json", http.StatusOK,
		`{"links":[{"rel":"item","href":"./00000/00000.json"}]}`)
	web.Reply("GET stac.overturemaps.org/2026-11-18.0/addresses/address/00000/00000.json", http.StatusOK,
		`{"bbox":[-130,40,-60,60],"assets":{"aws":{"href":"`+addressesURL+`"}}}`)
	web.Handle("GET stac.overturemaps.org/files/addresses-00000.parquet", func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "addresses-00000.parquet", time.Time{}, bytes.NewReader(data))
	})

	p := NewOvertureAddresses().(*plugin)
	p.cache.dir = t.TempDir()
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess
}

func photoAt(t *testing.T, sess *plugintest.Session, lat, lon float64) *dbt.Entity {
	t.Helper()
	f := sess.Asset(t, &oamfile.File{URL: "https://www.acme.example/brochure.pdf", Name: "brochure.pdf",
		Type: "application/pdf"})
	geo := sess.Asset(t, &contact.GeoLocation{Latitude: lat, Longitude: lon})
	sess.Edge(t, f, &oamgen.SimpleRelation{Name: "contains"}, geo)
	return geo
}

func addressesAt(t *testing.T, sess *plugintest.Session, geo *dbt.Entity) []*contact.StreetAddress {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().IncomingEdges(ctx, geo, time.Time{}, "geolocation")
	if err != nil {
		return nil
	}
	var out []*contact.StreetAddress
	for _, edge := range edges {
		ent, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		if a, ok := ent.Asset.(*contact.StreetAddress); ok {
			out = append(out, a)
		}
	}
	return out
}

// A photo's position is given the nearest address point with a number
// within 50 meters: its number, street, city and province, without its
// unit.
func TestOvertureAddressesGivesAPhotosPositionItsAddress(t *testing.T) {
	p, sess := addressesSession(t)
	geo := photoAt(t, sess, 45.5, -75.25)
	if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
		t.Fatal(err)
	}
	got := addressesAt(t, sess, geo)
	if len(got) != 1 {
		t.Fatalf("addresses %+v", got)
	}
	a := got[0]
	if a.BuildingNumber != "12" || a.Country != "CA" || a.Unit != "" || a.PostalCode == "" ||
		!strings.EqualFold(a.City, "Anytown") {
		t.Errorf("address %+v", a)
	}
}

// A position with no address point with a number within 50 meters is
// given none.
func TestOvertureAddressesNeedsAPointNearby(t *testing.T) {
	p, sess := addressesSession(t)
	// about 170 m from the nearest numbered point
	geo := photoAt(t, sess, 45.5015, -75.25)
	if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := addressesAt(t, sess, geo); len(got) != 0 {
		t.Errorf("addresses %+v", got)
	}
}

func TestNearestAddress(t *testing.T) {
	points := []addressPoint{
		{Number: "40", Street: "Main Street", Country: "CA", Levels: []string{"ON", "Anytown"}, Lat: 45.5003, Lon: -75.25},
		{Number: "12", Street: "Main Street", Country: "CA", Levels: []string{"ON", "Anytown"}, Lat: 45.5001, Lon: -75.25},
		{Street: "Main Street", Country: "CA", Levels: []string{"ON", "Anytown"}, Lat: 45.5, Lon: -75.25},
	}
	if a := nearestAddress(points, 45.5, -75.25); a == nil || a.BuildingNumber != "12" {
		t.Errorf("nearest %+v", a)
	}
	if a := nearestAddress(points[2:], 45.5, -75.25); a != nil {
		t.Errorf("a point without a number was taken: %+v", a)
	}
}
