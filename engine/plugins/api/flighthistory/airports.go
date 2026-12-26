// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"cmp"
	"encoding/csv"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// airport is what is kept of an airport.
type airport struct {
	ICAO string
	Name string
	City string
	Lat  float64
	Lon  float64
}

// airportCode is a code and the column of the airports that holds it.
type airportCode struct{ column, code string }

// codeColumns are the columns an airport is found by.
var codeColumns = []string{"icao_code", "gps_code", "iata_code", "local_code"}

// airportsFile returns the path of the airports, downloaded when there is no
// copy or it is older than the refresh time, or "" when there is none or the
// session ended before its turn to look came.
func (p *plugin) airportsFile(e *et.Event, logged slog.Attr) string {
	select {
	case p.downloading <- struct{}{}:
		defer func() { <-p.downloading }()
	case <-e.Session.Ctx().Done():
		return ""
	}

	path := filepath.Join(p.dir, "airports.csv")
	err := os.MkdirAll(p.dir, 0o755)
	if err == nil {
		err = support.CachedDownload(e, p.rules.AirportsURL, path,
			time.Duration(p.rules.AirportsRefreshDays)*24*time.Hour, 10*time.Minute, p.rules.AirportsMaxBytes)
	}
	if err != nil {
		e.Session.Log().Info("the airports' names and positions could not be refreshed", "error", err.Error(), logged)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		return ""
	}
	return path
}

// visits returns the landings by airport, the most visited first. An airport
// whose name and position are not known is kept with its code alone.
func (l *lookup) visits(landed map[airportCodes]int) []graph.AirportVisits {
	// a month without a landing is stored as an empty list, not as none
	out := make([]graph.AirportVisits, 0, len(landed))
	if len(landed) == 0 {
		return out
	}

	known := l.airports(landed)
	at := map[string]int{} // where each airport is in out
	for codes, n := range landed {
		a := known[codes]
		code := cmp.Or(codes.ICAO, a.ICAO, codes.LID, codes.IATA)
		i, ok := at[code]
		if !ok {
			i = len(out)
			at[code] = i
			out = append(out, graph.AirportVisits{Code: code})
		}
		out[i].Arrivals += n
		if a.Name != "" {
			out[i].Name, out[i].City, out[i].Lat, out[i].Lon = a.Name, a.City, a.Lat, a.Lon
		}
	}
	slices.SortFunc(out, func(a, b graph.AirportVisits) int {
		return cmp.Or(cmp.Compare(b.Arrivals, a.Arrivals), cmp.Compare(a.Code, b.Code))
	})
	return out
}

// airports returns what is known of the airports landed at.
func (l *lookup) airports(landed map[airportCodes]int) map[airportCodes]airport {
	path := l.airportsFile()
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err == nil {
		defer func() { _ = f.Close() }()
		var known map[airportCodes]airport
		if known, err = readAirports(f, landed); err == nil {
			return known
		}
	}
	l.e.Session.Log().Info("the airports' names and positions could not be read", "error", err.Error(), l.logged)
	return nil
}

// readAirports finds the airports landed at in OurAirports' file, reading it a
// row at a time and keeping only the rows whose code was landed at. An airport
// is found by its ICAO code first and then by the others. A code that two rows
// have, as a local code of two countries can, finds neither: no position is
// better than another airport's.
func readAirports(r io.Reader, landed map[airportCodes]int) (map[airportCodes]airport, error) {
	wanted := map[string]bool{}
	for codes := range landed {
		wanted[codes.ICAO], wanted[codes.IATA], wanted[codes.LID] = true, true, true
	}
	delete(wanted, "")

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.TrimSpace(h)] = i
	}
	for _, name := range append([]string{"name", "municipality", "latitude_deg", "longitude_deg"}, codeColumns...) {
		if _, ok := col[name]; !ok {
			return nil, errors.New("the airports have no " + name + " column")
		}
	}

	rows := map[airportCode]airport{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		var bad *csv.ParseError
		if errors.As(err, &bad) {
			continue
		}
		if err != nil {
			return nil, err
		}

		field := func(name string) string {
			if i := col[name]; i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		for _, column := range codeColumns {
			k := airportCode{column, field(column)}
			if !wanted[k.code] {
				continue
			}
			var a airport
			if _, twice := rows[k]; !twice {
				a = airport{ICAO: field("icao_code"), Name: field("name"), City: field("municipality")}
				lat, laterr := strconv.ParseFloat(field("latitude_deg"), 64)
				lon, lonerr := strconv.ParseFloat(field("longitude_deg"), 64)
				if laterr == nil && lonerr == nil {
					a.Lat, a.Lon = lat, lon
				}
			}
			rows[k] = a
		}
	}

	known := map[airportCodes]airport{}
	for codes := range landed {
		for _, k := range []airportCode{{"icao_code", codes.ICAO}, {"gps_code", codes.ICAO},
			{"iata_code", codes.IATA}, {"gps_code", codes.LID}, {"local_code", codes.LID}} {
			if a := rows[k]; a != (airport{}) {
				known[codes] = a
				break
			}
		}
	}
	return known, nil
}
