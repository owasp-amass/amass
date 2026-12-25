// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// registryRules are aircraft_registry.json. The maps are from the FAA's code
// to what it means.
type registryRules struct {
	License             string            `json:"_license"`
	About               string            `json:"_about"`
	Page                string            `json:"page"`
	Manual              string            `json:"manual"`
	DataURL             string            `json:"data_url"`
	RefreshDays         int               `json:"refresh_days"`
	MaxBytes            int64             `json:"max_bytes"`
	MaxTableBytes       int64             `json:"max_table_bytes"`
	MasterTable         string            `json:"master_table"`
	RegistrationField   string            `json:"registration_field"`
	NameField           string            `json:"name_field"`
	YearField           string            `json:"year_field"`
	ModelCodeField      string            `json:"model_code_field"`
	RegistrantTypeField string            `json:"registrant_type_field"`
	RegistrantTypes     map[string]string `json:"registrant_types"`
	StatusField         string            `json:"status_field"`
	ValidStatuses       map[string]string `json:"valid_statuses"`
	ExpirationField     string            `json:"expiration_field"`
	IssuedField         string            `json:"issued_field"`
	AircraftTypeField   string            `json:"aircraft_type_field"`
	AircraftTypes       map[string]string `json:"aircraft_types"`
	EngineTypeField     string            `json:"engine_type_field"`
	EngineTypes         map[string]string `json:"engine_types"`
	FractionalField     string            `json:"fractional_field"`
	FractionalValue     string            `json:"fractional_value"`
	ReferenceTable      string            `json:"reference_table"`
	ReferenceCodeField  string            `json:"reference_code_field"`
	ManufacturerField   string            `json:"manufacturer_field"`
	ModelField          string            `json:"model_field"`
	SeatsField          string            `json:"seats_field"`
	BuilderField        string            `json:"builder_field"`
	TypeCertificated    string            `json:"type_certificated"`
	MinSeats            int               `json:"min_seats"`
	MaxSeats            int               `json:"max_seats"`
	MaxAircraft         int               `json:"max_aircraft"`
	OwnerPatterns       []string          `json:"owner_patterns"`
	owners              []*regexp.Regexp
}

var loadRules = sync.OnceValue(func() registryRules {
	var r registryRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("aircraft_registry.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("aircraft_registry.json: " + err.Error())
	}
	if !strings.HasPrefix(r.DataURL, "https://") || !strings.HasPrefix(r.Manual, "https://") ||
		r.RefreshDays < 1 || r.MaxBytes < 1 || r.MaxTableBytes < 1 || r.MinSeats < 1 || r.MaxSeats < r.MinSeats ||
		r.MaxAircraft < 1 {
		panic("aircraft_registry.json: data_url, manual and limits are required")
	}
	if len(r.RegistrantTypes) == 0 || len(r.ValidStatuses) == 0 || len(r.AircraftTypes) == 0 ||
		len(r.EngineTypes) == 0 || len(r.OwnerPatterns) == 0 {
		panic("aircraft_registry.json: the kept types and statuses and owner_patterns are required")
	}
	for _, p := range r.OwnerPatterns {
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			panic("aircraft_registry.json: owner_patterns: " + err.Error())
		}
		r.owners = append(r.owners, re)
	}
	return r
})

// aircraft is a business aircraft registered to a company, whose name is not
// kept: Key is its hash (nameHash). Fleet is how many jets and turboprops of
// any size are registered under the company's name.
type aircraft struct {
	Key          string `json:"key"`
	Registration string `json:"registration"`
	Model        string `json:"model,omitempty"`
	Year         int    `json:"year,omitempty"`
	Since        string `json:"since,omitempty"`
	Fleet        int    `json:"fleet"`
}

// nameHash returns the SHA-256 hash of an organization's normalized name, by
// which a kept aircraft is found, or "" for a name with no words.
func nameHash(name string) string {
	key := semantics.OrgNameKey(name)
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// readRegistry reads the business aircraft of companies from the FAA's
// download, a row at a time, and returns them with the number of rows read.
// What a row must be to be kept is in aircraft_registry.json; nothing of any
// other row outlives its reading.
func readRegistry(data io.ReaderAt, size int64, now time.Time) ([]aircraft, int, error) {
	r := loadRules()
	z, err := zip.NewReader(data, size)
	if err != nil {
		return nil, 0, err
	}

	models := map[string]string{}
	if err := eachRow(z, r.ReferenceTable, r.MaxTableBytes,
		[]string{r.ReferenceCodeField, r.ManufacturerField, r.ModelField, r.SeatsField},
		func(field func(string) string) {
			if n, err := strconv.Atoi(field(r.SeatsField)); err != nil || n < r.MinSeats || n > r.MaxSeats {
				return
			}
			// the manufacturer of a home-built aircraft is a person
			model := ""
			if field(r.BuilderField) == r.TypeCertificated {
				model = oneLine(field(r.ManufacturerField) + " " + field(r.ModelField))
			}
			models[strings.Clone(field(r.ReferenceCodeField))] = model
		}); err != nil {
		return nil, 0, err
	}

	var out []aircraft
	rows, today := 0, now.Format(time.DateOnly)
	fleet := map[string]int{}
	if err := eachRow(z, r.MasterTable, r.MaxTableBytes,
		[]string{r.RegistrationField, r.NameField, r.YearField, r.ModelCodeField, r.RegistrantTypeField,
			r.StatusField, r.ExpirationField, r.AircraftTypeField, r.EngineTypeField, r.FractionalField},
		func(field func(string) string) {
			rows++
			if r.RegistrantTypes[field(r.RegistrantTypeField)] == "" || r.ValidStatuses[field(r.StatusField)] == "" ||
				r.AircraftTypes[field(r.AircraftTypeField)] == "" || r.EngineTypes[field(r.EngineTypeField)] == "" ||
				field(r.FractionalField) == r.FractionalValue {
				return
			}
			if exp := date(field(r.ExpirationField)); exp != "" && exp < today {
				return
			}
			name := oneLine(field(r.NameField))
			reg := registration(field(r.RegistrationField))
			if reg == "" || !companyName(name) || r.ownerForOthers(name) {
				return
			}

			// an airliner is not kept, but it counts to the fleet
			key := nameHash(name)
			fleet[key]++
			model, ok := models[field(r.ModelCodeField)]
			if !ok {
				return
			}
			year, _ := strconv.Atoi(field(r.YearField))
			out = append(out, aircraft{Key: key, Registration: reg, Model: model, Year: year,
				Since: date(field(r.IssuedField))})
		}); err != nil {
		return nil, rows, err
	}
	// a table laid out another way would read as a registry without companies
	if len(out) == 0 {
		return nil, rows, errors.New("the registry lists no company's aircraft")
	}
	for i := range out {
		out[i].Fleet = fleet[out[i].Key]
	}
	return out, rows, nil
}

// eachRow calls fn for each row of the download's table, with a function that
// returns a field of the row by its column's name, or "" when the table has no
// such column, which is an error for those in need. The tables are comma
// delimited without quoting, so a quotation mark is only a character, and a
// row with more or fewer fields than the header is skipped: its fields cannot
// be told apart.
func eachRow(z *zip.Reader, table string, maxBytes int64, need []string,
	fn func(field func(string) string)) error {
	for _, f := range z.File {
		if !strings.EqualFold(path.Base(f.Name), table) {
			continue
		}
		// a reader stops at the size the archive declares
		if f.UncompressedSize64 > uint64(maxBytes) {
			return fmt.Errorf("%s: %d bytes is over the %d byte limit", table, f.UncompressedSize64, maxBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()

		sc := bufio.NewScanner(rc)
		if !sc.Scan() {
			return fmt.Errorf("%s: %w", table, cmp.Or(sc.Err(), io.ErrUnexpectedEOF))
		}
		header := strings.Split(strings.TrimPrefix(sc.Text(), "\ufeff"), ",")
		col := map[string]int{}
		for i, h := range header {
			col[strings.ToUpper(strings.TrimSpace(h))] = i
		}
		for _, n := range need {
			if _, ok := col[n]; !ok {
				return fmt.Errorf("%s has no %s column", table, n)
			}
		}

		var row []string
		field := func(name string) string {
			if i, ok := col[name]; ok {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		for sc.Scan() {
			if row = strings.Split(sc.Text(), ","); len(row) == len(header) {
				fn(field)
			}
		}
		return sc.Err()
	}
	return fmt.Errorf("%s is not in the download", table)
}

// registration writes an N-number, which the registry lists without its N, as
// it is painted on the aircraft, or "" for what is not one. The FAA's rules on
// which numbers it assigns are not checked.
func registration(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(s), "N")
	if s == "" || len(s) > 5 || strings.ContainsFunc(s, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'A' || c > 'Z')
	}) {
		return ""
	}
	return "N" + s
}

// date writes the registry's date, eight digits with the year first, as
// "2024-05-17", or "" for what is not one. The FAA's description of the tables
// writes it with slashes.
func date(s string) string {
	t, err := time.Parse("20060102", strings.ReplaceAll(s, "/", ""))
	if err != nil {
		return ""
	}
	return t.Format(time.DateOnly)
}

// companyName reports whether a registrant's name is an organization's and
// nothing in it reads as a person's.
func companyName(name string) bool {
	var clues semantics.NameClues
	if p, ok := semantics.ParsePersonName(name); ok {
		clues.First, clues.Middle, clues.Last = p.First, p.Middle, p.Last
	}
	kind, _ := semantics.NameKindOf(name, clues)
	return kind == semantics.NameKindOrganization
}

// ownerForOthers reports whether the registrant holds or lets aircraft that
// others fly: an owner trustee, or a leasing or fractional ownership company.
func (r registryRules) ownerForOthers(name string) bool {
	for _, re := range r.owners {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// oneLine joins the words of a padded field by single spaces, in a string
// that does not hold on to the row it was cut from.
func oneLine(s string) string {
	return strings.Clone(strings.Join(strings.Fields(s), " "))
}

// index is the kept aircraft by the hash of the registrant's name.
type index map[string][]aircraft

// lookup returns the aircraft registered under any of the names, each with
// the name it was found by as its registrant, and how many jets and
// turboprops of any size are.
func (x index) lookup(names []string) ([]graph.AircraftInfo, int) {
	var out []graph.AircraftInfo
	fleet := 0
	seen := map[string]bool{"": true}
	for _, n := range names {
		key := nameHash(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		for _, a := range x[key] {
			out = append(out, graph.AircraftInfo{Registration: a.Registration, Model: a.Model, Registrant: n,
				Year: a.Year, Since: a.Since})
		}
		if found := x[key]; len(found) > 0 {
			fleet += found[0].Fleet
		}
	}
	return out, fleet
}

// writeKept writes the kept aircraft to path, whole or not at all.
func writeKept(path string, kept []aircraft) error {
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// readKept reads the kept aircraft written to path. A file that lists none is
// not one writeKept wrote, and read as a registry it would say that every
// organization sold what it had.
func readKept(path string) (index, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kept []aircraft
	if err := json.Unmarshal(data, &kept); err != nil {
		return nil, err
	}
	x := index{}
	for _, a := range kept {
		if a.Key != "" && a.Registration != "" {
			x[a.Key] = append(x[a.Key], a)
		}
	}
	if len(x) == 0 {
		return nil, errors.New("no aircraft in it")
	}
	return x, nil
}
