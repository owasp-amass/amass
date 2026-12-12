// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ipeds

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// directoryRules are ipeds_directory.json.
type directoryRules struct {
	License           string            `json:"_license"`
	About             string            `json:"_about"`
	DataURL           string            `json:"data_url"`
	Manual            string            `json:"manual"`
	YearsBack         int               `json:"years_back"`
	RefreshDays       int               `json:"refresh_days"`
	MaxBytes          int64             `json:"max_bytes"`
	NameField         string            `json:"name_field"`
	AliasField        string            `json:"alias_field"`
	AliasSeparators   []string          `json:"alias_separators"`
	ActiveField       string            `json:"active_field"`
	ActiveValue       string            `json:"active_value"`
	ClosedField       string            `json:"closed_field"`
	OpenValue         string            `json:"open_value"`
	IdentifierFields  map[string]string `json:"identifier_fields"`
	URLFields         []string          `json:"url_fields"`
	PageFields        map[string]string `json:"page_fields"`
	SystemTypeField   string            `json:"system_type_field"`
	SystemMemberValue string            `json:"system_member_value"`
	SystemNameField   string            `json:"system_name_field"`
	SystemCodeField   string            `json:"system_code_field"`
	SystemIdentifier  string            `json:"system_identifier"`
}

var loadRules = sync.OnceValue(func() directoryRules {
	var r directoryRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("ipeds_directory.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("ipeds_directory.json: " + err.Error())
	}
	if !strings.HasPrefix(r.DataURL, "https://") || !strings.Contains(r.DataURL, "{year}") ||
		!strings.HasPrefix(r.Manual, "https://") || r.YearsBack < 1 || r.RefreshDays < 1 || r.MaxBytes < 1 ||
		r.NameField == "" || len(r.IdentifierFields) == 0 {
		panic("ipeds_directory.json: data_url, manual, limits, name_field and identifier_fields are required")
	}
	return r
})

// institution is one current institution of the directory. Pages says, for
// each of its URLs that is an office's page rather than its home page, what
// the page is (page_fields).
type institution struct {
	Name        string
	Identifiers map[string]string // by Identifier type
	URLs        []string
	Pages       map[string]string
	SystemName  string
	SystemCode  string
}

// directory is the current institutions, by the normalized form of each name
// they are known by.
type directory struct {
	byName map[string][]*institution
}

// lookup returns the one current institution known by name, or nil when
// none or several are.
func (d *directory) lookup(name string) *institution {
	if d == nil {
		return nil
	}
	found := d.byName[semantics.OrgNameKey(name)]
	if len(found) != 1 {
		return nil
	}
	return found[0]
}

// readDirectory reads the directory CSV inside the HD file at data.
func readDirectory(data []byte, maxBytes int64) (*directory, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	for _, f := range z.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(rc, maxBytes))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		return parseDirectory(body)
	}
	return nil, errors.New("the directory file holds no CSV")
}

// parseDirectory reads the directory's records, its columns found by name.
func parseDirectory(body []byte) (*directory, error) {
	r := loadRules()
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(body) {
		body = latin1(body)
	}
	cr := csv.NewReader(bytes.NewReader(body))
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToUpper(strings.TrimSpace(h))] = i
	}
	if _, ok := col[r.NameField]; !ok {
		return nil, errors.New("the directory has no " + r.NameField + " column")
	}
	field := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			if v := strings.TrimSpace(rec[i]); v != "-1" && v != "-2" || name == r.ClosedField {
				return v
			}
		}
		return ""
	}

	d := &directory{byName: map[string][]*institution{}}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if r.ActiveField != "" && field(rec, r.ActiveField) != r.ActiveValue {
			continue
		}
		if r.ClosedField != "" && field(rec, r.ClosedField) != r.OpenValue {
			continue
		}
		in := &institution{Name: field(rec, r.NameField), Identifiers: map[string]string{}}
		if in.Name == "" {
			continue
		}
		for _, f := range slices.Sorted(maps.Keys(r.IdentifierFields)) {
			if v := field(rec, f); v != "" {
				in.Identifiers[r.IdentifierFields[f]] = v
			}
		}
		for _, f := range r.URLFields {
			if u := webAddress(field(rec, f)); u != "" && !slices.Contains(in.URLs, u) {
				in.URLs = append(in.URLs, u)
				if page := r.PageFields[f]; page != "" {
					if in.Pages == nil {
						in.Pages = map[string]string{}
					}
					in.Pages[u] = page
				}
			}
		}
		if field(rec, r.SystemTypeField) == r.SystemMemberValue {
			in.SystemName, in.SystemCode = field(rec, r.SystemNameField), field(rec, r.SystemCodeField)
		}

		names := []string{in.Name}
		if a := field(rec, r.AliasField); a != "" {
			names = append(names, splitAliases(a, r.AliasSeparators)...)
		}
		seen := map[string]bool{}
		for _, n := range names {
			if k := semantics.OrgNameKey(n); k != "" && !seen[k] {
				seen[k] = true
				d.byName[k] = append(d.byName[k], in)
			}
		}
	}
	return d, nil
}

// splitAliases splits an alias list at its separators. An alias of one word
// (an abbreviation, or the city an institution is known by) names other
// organizations too, and is not used.
func splitAliases(s string, seps []string) []string {
	parts := []string{s}
	for _, sep := range seps {
		var next []string
		for _, p := range parts {
			next = append(next, strings.Split(p, sep)...)
		}
		parts = next
	}
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); len(strings.Fields(p)) > 1 {
			out = append(out, p)
		}
	}
	return out
}

// schemeRe finds a URL's scheme.
var schemeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// webAddress writes a directory web address as a URL: the directory gives
// most without a scheme ("www.example.edu/").
func webAddress(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t") {
		return ""
	}
	if !schemeRe.MatchString(s) {
		s = "https://" + s
	}
	return s
}

// latin1 converts Latin-1 text to UTF-8.
func latin1(b []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(b))
	for _, c := range b {
		out.WriteRune(rune(c))
	}
	return out.Bytes()
}
