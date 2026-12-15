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
	"github.com/apache/arrow-go/v18/parquet/metadata"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	orgsupport "github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

const fileURL = "https://stac.overturemaps.org/files/part-00000.parquet"

// placeSchema is the part of Overture's place schema the collector reads,
// with a field it does not read.
var placeSchema = arrow.NewSchema([]arrow.Field{
	{Name: "id", Type: arrow.BinaryTypes.String},
	{Name: "names", Type: arrow.StructOf(arrow.Field{Name: "primary", Type: arrow.BinaryTypes.String, Nullable: true}),
		Nullable: true},
	{Name: "confidence", Type: arrow.PrimitiveTypes.Float64, Nullable: true},
	{Name: "operating_status", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "basic_category", Type: arrow.BinaryTypes.String, Nullable: true},
	{Name: "websites", Type: arrow.ListOf(arrow.BinaryTypes.String), Nullable: true},
	{Name: "addresses", Type: arrow.ListOf(arrow.StructOf(
		arrow.Field{Name: "freeform", Type: arrow.BinaryTypes.String, Nullable: true},
		arrow.Field{Name: "locality", Type: arrow.BinaryTypes.String, Nullable: true},
		arrow.Field{Name: "postcode", Type: arrow.BinaryTypes.String, Nullable: true},
		arrow.Field{Name: "region", Type: arrow.BinaryTypes.String, Nullable: true},
		arrow.Field{Name: "country", Type: arrow.BinaryTypes.String, Nullable: true},
	)), Nullable: true},
	{Name: "bbox", Type: arrow.StructOf(
		arrow.Field{Name: "xmin", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "xmax", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "ymin", Type: arrow.PrimitiveTypes.Float32},
		arrow.Field{Name: "ymax", Type: arrow.PrimitiveTypes.Float32},
	)},
}, nil)

// Made-up places. The first three stand near the address; the fourth is
// listed at the same street line in a town far away, in a row group of its
// own.
const placesJSON = `[
{"id":"p1","names":{"primary":"Acme Widgets"},"confidence":0.9,"operating_status":"open","basic_category":"shop",
 "websites":["https://www.acme.example/"],
 "addresses":[{"freeform":"100 Main Street","locality":"Anytown","postcode":"13500","region":"NY","country":"US"}],
 "bbox":{"xmin":-75.2001,"xmax":-75.2001,"ymin":43.1001,"ymax":43.1001}},
{"id":"p2","names":{"primary":"Acme Tenant"},"confidence":0.9,"operating_status":"open","basic_category":"office",
 "websites":["https://tenant.acme.example/"],
 "addresses":[{"freeform":"100 Main St, Suite 200","locality":"Anytown","postcode":"13500","region":"NY","country":"US"}],
 "bbox":{"xmin":-75.2002,"xmax":-75.2002,"ymin":43.1002,"ymax":43.1002}},
{"id":"p3","names":{"primary":"Acme Next Door"},"confidence":0.9,"operating_status":"open","basic_category":"shop",
 "websites":["https://door.acme.example/"],
 "addresses":[{"freeform":"102 Main St","locality":"Anytown","postcode":"13500","region":"NY","country":"US"}],
 "bbox":{"xmin":-75.2003,"xmax":-75.2003,"ymin":43.1003,"ymax":43.1003}},
{"id":"p4","names":{"primary":"Acme Faraway"},"confidence":0.9,"operating_status":"open","basic_category":"shop",
 "websites":["https://far.acme.example/"],
 "addresses":[{"freeform":"100 Main St","locality":"Elsewhere","postcode":"90000","region":"CA","country":"US"}],
 "bbox":{"xmin":-120.5,"xmax":-120.5,"ymin":37.25,"ymax":37.25}}
]`

// placesFile writes the places as a Parquet file, three rows to a row
// group, with statistics.
func placesFile(t *testing.T) []byte {
	t.Helper()
	rec, _, err := array.RecordFromJSON(memory.DefaultAllocator, placeSchema, strings.NewReader(placesJSON))
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Release()
	tbl := array.NewTableFromRecords(placeSchema, []arrow.RecordBatch{rec})
	defer tbl.Release()

	var buf bytes.Buffer
	props := parquet.NewWriterProperties(parquet.WithStats(true))
	if err := pqarrow.WriteTable(tbl, &buf, 3, props, pqarrow.DefaultWriterProps()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func overtureSession(t *testing.T) (*plugin, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)

	data := placesFile(t)
	web := sess.Web()
	web.Reply("GET stac.overturemaps.org/catalog.json", http.StatusOK, `{"latest":"2026-11-18.0","links":[]}`)
	web.Reply("GET stac.overturemaps.org/2026-11-18.0/places/place/collection.json", http.StatusOK,
		`{"links":[{"rel":"root","href":"../../../catalog.json"},{"rel":"item","href":"./00000/00000.json"}]}`)
	web.Reply("GET stac.overturemaps.org/2026-11-18.0/places/place/00000/00000.json", http.StatusOK,
		`{"bbox":[-125,30,-70,45],"assets":{"azure":{"href":"https://elsewhere.example/x.json"},"aws":{"href":"`+
			fileURL+`"}}}`)
	web.Handle("GET stac.overturemaps.org/files/part-00000.parquet", func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "part-00000.parquet", time.Time{}, bytes.NewReader(data))
	})

	p := NewOverture().(*plugin)
	p.cache.dir = t.TempDir()
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess
}

// anytown is a made-up address, given the position a geocoder would.
func anytown(t *testing.T, sess *plugintest.Session) *dbt.Entity {
	t.Helper()
	addr := sess.Asset(t, &contact.StreetAddress{Address: "100 MAIN ST, ANYTOWN, NY 13500, US",
		BuildingNumber: "100", StreetName: "MAIN ST", City: "ANYTOWN", Province: "NY", PostalCode: "13500",
		Country: "US"})
	if support.StoreGeoLocation(context.Background(), sess, addr, 43.1, -75.2, 0,
		&et.Source{Name: "test", Confidence: 90}) == nil {
		t.Fatal("the position was not stored")
	}
	return addr
}

// orgs returns the organizations tied to the address through a
// ContactRecord, by lowercase name.
func orgs(t *testing.T, sess *plugintest.Session, addr *dbt.Entity) map[string]*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	out := map[string]*dbt.Entity{}
	edges, err := sess.DB().IncomingEdges(ctx, addr, time.Time{}, "street_address")
	if err != nil {
		return out
	}
	for _, edge := range edges {
		cr, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		oe, err := sess.DB().OutgoingEdges(ctx, cr, time.Time{}, "organization")
		if err != nil {
			continue
		}
		for _, o := range oe {
			ent, err := sess.DB().FindEntityById(ctx, o.ToEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			if org, ok := ent.Asset.(*oamorg.Organization); ok {
				// the stored name is in the form CreateOrgAsset keeps
				out[strings.ToLower(org.Name)] = ent
			}
		}
	}
	return out
}

// A place listed at the address, with its house number and street and no
// unit, is stored with its website as a listed page; a tenant in a suite,
// the place next door and the same street line in another town are not.
func TestPlacesListedAtTheAddress(t *testing.T) {
	p, sess := overtureSession(t)
	addr := anytown(t, sess)
	if err := p.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	found := orgs(t, sess, addr)
	if len(found) != 1 || found["acme widgets"] == nil {
		t.Fatalf("organizations at the address: %v", found)
	}

	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, found["acme widgets"], time.Time{}, "website")
	if err != nil || len(edges) != 1 {
		t.Fatalf("website edges %d, %v", len(edges), err)
	}
	ent, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := ent.Asset.(*oamurl.URL); !ok || u.Host != "www.acme.example" {
		t.Fatalf("website %+v", ent.Asset)
	}
	tags, _ := sess.DB().FindEdgeTags(ctx, edges[0], time.Time{}, orgsupport.WebsitePageProperty)
	listed := false
	for _, tag := range tags {
		if sp, ok := tag.Property.(*oamgen.SimpleProperty); ok && sp.PropertyValue == listedPage {
			listed = true
		}
	}
	if !listed {
		t.Error("the website was not stored as a listed page, so it would count as an official website")
	}
}

// An address without a position is left for later: nothing is asked for,
// and once a geocoder has placed it, it is looked at.
func TestAddressWithoutAPositionWaits(t *testing.T) {
	p, sess := overtureSession(t)
	addr := sess.Asset(t, &contact.StreetAddress{Address: "100 MAIN ST, ANYTOWN, NY 13500, US",
		BuildingNumber: "100", StreetName: "MAIN ST", City: "ANYTOWN", Province: "NY", PostalCode: "13500",
		Country: "US"})
	e := &et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if n := len(sess.Web().Requests()); n != 0 {
		t.Fatalf("%d requests for an address without a position", n)
	}

	support.StoreGeoLocation(context.Background(), sess, addr, 43.1, -75.2, 0, &et.Source{Name: "test", Confidence: 90})
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if found := orgs(t, sess, addr); found["acme widgets"] == nil {
		t.Fatalf("organizations after the address was placed: %v", found)
	}
}

// Only the row groups whose box statistics hold the position are read.
func TestRowGroupsNarrowedByStatistics(t *testing.T) {
	data := placesFile(t)
	n := int64(len(data))
	footer := data[n-8-int64(le32(data[n-8:n-4])) : n-8]
	meta, err := metadata.NewFileMetaData(footer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if meta.NumRowGroups() != 2 {
		t.Fatalf("%d row groups", meta.NumRowGroups())
	}

	cols, box := columns(meta)
	if len(box) != 4 {
		t.Fatalf("box columns %v", box)
	}
	for _, c := range cols {
		if strings.HasPrefix(meta.Schema.Column(c).Path(), "basic_category") {
			t.Error("a column that is not used is read")
		}
	}
	if got := rowGroups(meta, box, 43.1, -75.2, placePad); len(got) != 1 || got[0] != 0 {
		t.Errorf("row groups near the address: %v", got)
	}
	if got := rowGroups(meta, box, 37.25, -120.5, placePad); len(got) != 1 || got[0] != 1 {
		t.Errorf("row groups near the other town: %v", got)
	}
	if got := rowGroups(meta, box, 0, 0, placePad); len(got) != 0 {
		t.Errorf("row groups far from every place: %v", got)
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

// The street line is read without libpostal: number, street, then unit.
func TestSplitLine(t *testing.T) {
	for line, want := range map[string][3]string{
		"100 Main Street":        {"100", "Main Street", ""},
		"100 Main St, Suite 200": {"100", "Main St", "Suite 200"},
		"12A North Ave Ste. 3":   {"12A", "North Ave", "Ste. 3"},
		"7 Elm Rd #4":            {"7", "Elm Rd", "#4"},
		"Main Street":            {"", "", ""},
		"100":                    {"", "", ""},
	} {
		got := splitLine(line)
		if want[0] == "" {
			if got != nil {
				t.Errorf("%q: %+v", line, got)
			}
			continue
		}
		if got == nil || got.BuildingNumber != want[0] || got.StreetName != want[1] || got.Unit != want[2] {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

// Websites on shared platforms, addresses and other schemes are not weighed.
func TestWebsitesWorthWeighing(t *testing.T) {
	got := websites([]string{"https://www.acme.example/", "mailto:info@acme.example", "http://192.0.2.10/",
		"https://localhost/", "ftp://files.acme.example/"})
	if len(got) != 1 || got["https://www.acme.example/"] != "www.acme.example" {
		t.Errorf("websites %v", got)
	}
}

// The footer is kept on disk for the release and read back; another
// release's footers are removed.
func TestFooterCache(t *testing.T) {
	c := footerCache{dir: t.TempDir()}
	c.store("r1", fileURL, []byte("footer"), 1234)
	if b, size := c.load("r1", fileURL); string(b) != "footer" || size != 1234 {
		t.Fatalf("loaded %q %d", b, size)
	}
	c.store("r2", fileURL, []byte("newer"), 99)
	if b, _ := c.load("r1", fileURL); b != nil {
		t.Error("an older release's footer was kept")
	}
}
