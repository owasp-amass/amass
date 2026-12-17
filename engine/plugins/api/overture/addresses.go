// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/apache/arrow-go/v18/parquet/metadata"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
)

// pointPad is how far, in degrees (about 100 m), the row groups read may
// lie from a position: wider than support.ReverseRadius, for points at a
// row group's edge.
const pointPad = 0.001

// addressPoint is what is kept of one of Overture's addresses: a point
// with its house number, street, postal code, country and address levels
// (most general first: in the United States, the state then the city). Its
// unit is not read: a position does not tell one unit of a building from
// another.
type addressPoint struct {
	Number, Street, Postcode, Country, PostalCity string
	Levels                                        []string
	Lat, Lon                                      float64
}

// NewOvertureAddresses returns the Overture Maps addresses collector: it
// gives a precise position (support.PrecisePosition) the nearest of
// Overture's address points within support.ReverseRadius, when Nominatim,
// Photon and OpenCage have given it none; and it places a street address the
// US Census Bureau and Nominatim did not place, at the address point with its
// number and street in its area (forward). Overture's addresses come from
// many open address datasets, by country; where a country is covered, an
// address point is its own record, not a guess.
func NewOvertureAddresses() et.Plugin {
	public, own := support.NominatimLimiters()
	return &plugin{
		public:     public,
		own:        own,
		name:       "Overture-Addresses",
		stac:       stacRoot,
		collection: addressesCollection,
		source:     &et.Source{Name: "Overture-Addresses", Confidence: 80},
		cache:      footerCache{dir: filepath.Join(os.TempDir(), "amass-overture-addresses")},
		metas:      map[string]*fileMeta{},
		groups:     map[string]any{},
	}
}

func (p *plugin) startAddresses(r et.Registry) error {
	// after Nominatim's, Photon's and OpenCage's: asked only about a
	// position they gave no address
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-GeoLocation",
		Position:     8,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.StreetAddress)},
		EventType:    oam.GeoLocation,
		Callback:     p.reverse,
	}); err != nil {
		return err
	}
	// after the US Census Bureau's and Nominatim's: asked only about an
	// address they did not place
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     9,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.GeoLocation)},
		EventType:    oam.StreetAddress,
		Callback:     p.forward,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) reverse(e *et.Event) error {
	g, ok := e.Entity.Asset.(*contact.GeoLocation)
	if !ok {
		return errors.New("failed to extract the GeoLocation asset")
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.GeoLocation), string(oam.StreetAddress), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Minute)
	defer cancel()
	if !support.PrecisePosition(ctx, e.Session, e.Entity) || support.Addressed(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	points, err := p.pointsNear(ctx, e, g.Latitude, g.Longitude, pointPad)
	if err != nil {
		// not marked as asked: the position is looked at again later
		e.Session.Log().Info("Overture addresses could not be read", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if loc := nearestAddress(points, g.Latitude, g.Longitude); loc != nil {
		if addr := support.StoreAddressAt(ctx, e.Session, e.Entity, loc, p.source); addr != nil {
			e.Session.Log().Info("position given its street address", "address", loc.Address,
				slog.Group("plugin", "name", p.name))
			if e.Dispatcher != nil {
				_ = e.Dispatcher.DispatchEvent(&et.Event{Name: loc.Address, Entity: addr, Session: e.Session})
			}
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// nearestAddress returns the street address of the nearest point with a
// house number and a street within support.ReverseRadius, or nil.
func nearestAddress(points []addressPoint, lat, lon float64) *contact.StreetAddress {
	var best *addressPoint
	bestDist := support.ReverseRadius
	for i := range points {
		pt := &points[i]
		if strings.TrimSpace(pt.Number) == "" || strings.TrimSpace(pt.Street) == "" || len(pt.Country) != 2 {
			continue
		}
		if d := support.Meters(lat, lon, pt.Lat, pt.Lon); d <= bestDist {
			best, bestDist = pt, d
		}
	}
	if best == nil {
		return nil
	}

	city, province := strings.TrimSpace(best.PostalCity), ""
	if n := len(best.Levels); n > 0 {
		if c := strings.TrimSpace(best.Levels[n-1]); c != "" {
			city = c
		}
		if n > 1 {
			province = strings.TrimSpace(best.Levels[0])
		}
	}
	return support.NormalizeStreetAddress(&contact.StreetAddress{
		BuildingNumber: strings.TrimSpace(best.Number),
		StreetName:     strings.TrimSpace(best.Street),
		City:           city,
		Province:       province,
		PostalCode:     strings.TrimSpace(best.Postcode),
		Country:        strings.ToUpper(best.Country),
	})
}

// maxAreaGroups bounds the row groups read for one address: an area wider
// than they hold is not read.
const maxAreaGroups = 16

// errTooWide says an area holds more row groups than are read at once.
var errTooWide = errors.New("the area spans more of Overture's addresses than are read at once")

// pointsNear returns the address points in the row groups that may hold
// points within pad degrees of the position.
func (p *plugin) pointsNear(ctx context.Context, e *et.Event, lat, lon, pad float64) ([]addressPoint, error) {
	rel, err := p.release(ctx, e)
	if err != nil {
		return nil, err
	}

	p.reading.Lock()
	defer p.reading.Unlock()

	type groupOf struct {
		src  *remoteFile
		fm   *fileMeta
		cols []int
		rg   int
	}
	var groups []groupOf
	for _, pt := range rel.covering(lat, lon, filePad+pad) {
		src := &remoteFile{ctx: ctx, client: support.BulkClient(e), url: pt.URL}
		fm, err := p.fileMeta(rel.Name, src)
		if err != nil {
			return nil, err
		}
		src.size = fm.size

		cols, box := addressColumns(fm.meta)
		for _, rg := range rowGroups(fm.meta, box, lat, lon, pad) {
			groups = append(groups, groupOf{src: src, fm: fm, cols: cols, rg: rg})
		}
	}
	if len(groups) > maxAreaGroups {
		return nil, errTooWide
	}

	var out []addressPoint
	for _, g := range groups {
		key := g.src.url + "#" + strconv.Itoa(g.rg)
		if kept, ok := p.kept(key); ok {
			points, _ := kept.([]addressPoint)
			out = append(out, points...)
			continue
		}
		e.Session.NetSem().Acquire()
		points, err := readPoints(ctx, g.src, g.fm.meta, g.cols, g.rg)
		e.Session.NetSem().Release()
		if err != nil {
			return nil, err
		}
		p.keep(key, points)
		out = append(out, points...)
	}
	return out, nil
}

// addressColumns returns the leaf columns of an address read, and the box
// columns by name (xmin, xmax, ymin, ymax).
func addressColumns(meta *metadata.FileMetaData) ([]int, map[string]int) {
	var cols []int
	box := map[string]int{}
	for i := 0; i < meta.Schema.NumColumns(); i++ {
		path := meta.Schema.Column(i).Path()
		last := path[strings.LastIndexByte(path, '.')+1:]
		switch {
		case path == "number", path == "street", path == "postcode", path == "country", path == "postal_city":
		case strings.HasPrefix(path, "bbox.") && strings.Count(path, ".") == 1:
			box[last] = i
		case strings.HasPrefix(path, "address_levels.") && last == "value":
		default:
			continue
		}
		cols = append(cols, i)
	}
	return cols, box
}

// readPoints reads the address points of one row group, only the columns
// an address is built from.
func readPoints(ctx context.Context, src *remoteFile, meta *metadata.FileMetaData, cols []int,
	rg int) ([]addressPoint, error) {
	if n := groupBytes(meta, rg, cols); n > maxGroupBytes {
		return nil, fmt.Errorf("row group %d needs %d bytes, more than the %d read at once", rg, n, maxGroupBytes)
	}

	rdr, err := file.NewParquetReader(src, file.WithMetadata(meta))
	if err != nil {
		return nil, err
	}
	fr, err := pqarrow.NewFileReader(rdr, pqarrow.ArrowReadProperties{}, memory.DefaultAllocator)
	if err != nil {
		return nil, err
	}
	tbl, err := fr.ReadRowGroups(ctx, cols, []int{rg})
	if err != nil {
		return nil, err
	}
	defer tbl.Release()

	var out []addressPoint
	tr := array.NewTableReader(tbl, 4096)
	defer tr.Release()
	for tr.Next() {
		out = append(out, recordPoints(tr.RecordBatch())...)
	}
	return out, nil
}

// recordPoints reads the address points of one batch of rows.
func recordPoints(rec arrow.RecordBatch) []addressPoint {
	cols := map[string]arrow.Array{}
	for i := 0; i < int(rec.NumCols()); i++ {
		cols[rec.ColumnName(i)] = rec.Column(i)
	}

	out := make([]addressPoint, int(rec.NumRows()))
	for r := range out {
		pt := &out[r]
		pt.Number = text(cols["number"], r)
		pt.Street = text(cols["street"], r)
		pt.Postcode = text(cols["postcode"], r)
		pt.Country = strings.ToUpper(strings.TrimSpace(text(cols["country"], r)))
		pt.PostalCity = text(cols["postal_city"], r)
		if b := cols["bbox"]; b != nil {
			// a point's box is the point
			pt.Lon = (number(child(b, "xmin"), r) + number(child(b, "xmax"), r)) / 2
			pt.Lat = (number(child(b, "ymin"), r) + number(child(b, "ymax"), r)) / 2
		}
		if vals, start, end, ok := span(cols["address_levels"], r); ok {
			value := child(vals, "value")
			for j := start; j < end; j++ {
				pt.Levels = append(pt.Levels, text(value, j))
			}
		}
	}
	return out
}
