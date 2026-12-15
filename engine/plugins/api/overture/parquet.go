// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"fmt"
	"strings"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/apache/arrow-go/v18/parquet/metadata"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
)

// maxGroupBytes bounds what is read of one row group: the columns a place
// is matched and stored from, compressed.
const maxGroupBytes = 256 << 20

// place is what is kept of one Overture place.
type place struct {
	// File is the release's file the place was read from.
	File       string
	ID         string
	Name       string
	Confidence float64
	Status     string
	Addresses  []placeAddress
	Websites   []string
	// West, South, East and North bound the place, in degrees.
	West, South, East, North float64
}

// placeAddress is one address of a place, as Overture writes it.
type placeAddress struct {
	Freeform, Locality, Postcode, Region, Country string
}

// near reports whether the place's box is within pad degrees of the point.
func (pl *place) near(lat, lon, pad float64) bool {
	return lon >= pl.West-pad && lon <= pl.East+pad && lat >= pl.South-pad && lat <= pl.North+pad
}

// addressFields are the fields of an address read.
var addressFields = map[string]bool{"freeform": true, "locality": true, "postcode": true, "region": true, "country": true}

// columns returns the leaf columns read, and the box columns by name
// (xmin, xmax, ymin, ymax).
func columns(meta *metadata.FileMetaData) ([]int, map[string]int) {
	var cols []int
	box := map[string]int{}
	for i := 0; i < meta.Schema.NumColumns(); i++ {
		path := meta.Schema.Column(i).Path()
		last := path[strings.LastIndexByte(path, '.')+1:]
		switch {
		case path == "id", path == "names.primary", path == "confidence", path == "operating_status":
		case strings.HasPrefix(path, "bbox.") && strings.Count(path, ".") == 1:
			box[last] = i
		case strings.HasPrefix(path, "addresses.") && addressFields[last]:
		case strings.HasPrefix(path, "websites."):
		default:
			continue
		}
		cols = append(cols, i)
	}
	return cols, box
}

// rowGroups returns the row groups whose places may lie within pad degrees
// of the point, from the statistics of the box columns. A row group whose
// statistics are missing is left out: without them the file cannot be
// narrowed, and reading all of it is what this avoids.
func rowGroups(meta *metadata.FileMetaData, box map[string]int, lat, lon, pad float64) []int {
	for _, k := range []string{"xmin", "xmax", "ymin", "ymax"} {
		if _, ok := box[k]; !ok {
			return nil
		}
	}

	var out []int
	for i := 0; i < meta.NumRowGroups(); i++ {
		rg := meta.RowGroup(i)
		xmin, _, ok1 := stats(rg, box["xmin"])
		_, xmax, ok2 := stats(rg, box["xmax"])
		ymin, _, ok3 := stats(rg, box["ymin"])
		_, ymax, ok4 := stats(rg, box["ymax"])
		if !ok1 || !ok2 || !ok3 || !ok4 {
			continue
		}
		if lon >= xmin-pad && lon <= xmax+pad && lat >= ymin-pad && lat <= ymax+pad {
			out = append(out, i)
		}
	}
	return out
}

// stats returns the least and greatest value of a column in a row group.
func stats(rg *metadata.RowGroupMetaData, col int) (lo, hi float64, ok bool) {
	cc, err := rg.ColumnChunk(col)
	if err != nil {
		return 0, 0, false
	}
	if set, err := cc.StatsSet(); err != nil || !set {
		return 0, 0, false
	}
	st, err := cc.Statistics()
	if err != nil || st == nil || !st.HasMinMax() {
		return 0, 0, false
	}
	switch s := st.(type) {
	case *metadata.Float32Statistics:
		return float64(s.Min()), float64(s.Max()), true
	case *metadata.Float64Statistics:
		return s.Min(), s.Max(), true
	}
	return 0, 0, false
}

// groupBytes is the compressed size of the columns in a row group.
func groupBytes(meta *metadata.FileMetaData, rg int, cols []int) int64 {
	var n int64
	g := meta.RowGroup(rg)
	for _, c := range cols {
		if cc, err := g.ColumnChunk(c); err == nil {
			n += cc.TotalCompressedSize()
		}
	}
	return n
}

// readGroup reads the places of one row group, only the columns they are
// matched and stored from.
func readGroup(ctx context.Context, src *remoteFile, meta *metadata.FileMetaData, cols []int, rg int) ([]place, error) {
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

	var out []place
	tr := array.NewTableReader(tbl, 4096)
	defer tr.Release()
	for tr.Next() {
		out = append(out, recordPlaces(tr.RecordBatch(), src.url)...)
	}
	return out, nil
}

// recordPlaces reads the places of one batch of rows.
func recordPlaces(rec arrow.RecordBatch, fileURL string) []place {
	cols := map[string]arrow.Array{}
	for i := 0; i < int(rec.NumCols()); i++ {
		cols[rec.ColumnName(i)] = rec.Column(i)
	}

	out := make([]place, int(rec.NumRows()))
	for r := range out {
		pl := &out[r]
		pl.File = fileURL
		pl.ID = text(cols["id"], r)
		pl.Name = text(child(cols["names"], "primary"), r)
		pl.Confidence = number(cols["confidence"], r)
		pl.Status = text(cols["operating_status"], r)
		if b := cols["bbox"]; b != nil {
			pl.West = number(child(b, "xmin"), r)
			pl.East = number(child(b, "xmax"), r)
			pl.South = number(child(b, "ymin"), r)
			pl.North = number(child(b, "ymax"), r)
		}
		pl.Websites = texts(cols["websites"], r)
		pl.Addresses = addresses(cols["addresses"], r)
	}
	return out
}

// child returns the field of a struct column, or nil.
func child(a arrow.Array, name string) arrow.Array {
	s, ok := a.(*array.Struct)
	if !ok {
		return nil
	}
	st, ok := s.DataType().(*arrow.StructType)
	if !ok {
		return nil
	}
	i, ok := st.FieldIdx(name)
	if !ok {
		return nil
	}
	return s.Field(i)
}

// text returns a string value, or "".
func text(a arrow.Array, i int) string {
	if a == nil || i >= a.Len() || a.IsNull(i) {
		return ""
	}
	switch v := a.(type) {
	case *array.String:
		return v.Value(i)
	case *array.LargeString:
		return v.Value(i)
	}
	return ""
}

// number returns a floating-point value, or 0.
func number(a arrow.Array, i int) float64 {
	if a == nil || i >= a.Len() || a.IsNull(i) {
		return 0
	}
	switch v := a.(type) {
	case *array.Float32:
		return float64(v.Value(i))
	case *array.Float64:
		return v.Value(i)
	}
	return 0
}

// span returns the values of a list column and where row i's lie in them.
func span(a arrow.Array, i int) (arrow.Array, int, int, bool) {
	l, ok := a.(*array.List)
	if !ok || i >= l.Len() || l.IsNull(i) {
		return nil, 0, 0, false
	}
	start, end := l.ValueOffsets(i)
	return l.ListValues(), int(start), int(end), true
}

// texts returns row i of a list of strings.
func texts(a arrow.Array, i int) []string {
	vals, start, end, ok := span(a, i)
	if !ok {
		return nil
	}
	var out []string
	for j := start; j < end; j++ {
		if s := strings.TrimSpace(text(vals, j)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// addresses returns row i of the list of addresses.
func addresses(a arrow.Array, i int) []placeAddress {
	vals, start, end, ok := span(a, i)
	if !ok {
		return nil
	}
	free, loc, post := child(vals, "freeform"), child(vals, "locality"), child(vals, "postcode")
	region, country := child(vals, "region"), child(vals, "country")

	var out []placeAddress
	for j := start; j < end; j++ {
		out = append(out, placeAddress{
			Freeform: text(free, j), Locality: text(loc, j), Postcode: text(post, j),
			Region: text(region, j), Country: text(country, j),
		})
	}
	return out
}
