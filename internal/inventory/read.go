// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Item is one asset, as an inventory lists it or as Amass holds it.
type Item struct {
	Kind Kind
	// Key is what the asset is matched by (Key), Alt other keys the same
	// asset has (a certificate's key hash beside its serial number), and
	// Label the asset as it was written or as Amass names it.
	Key   string
	Alt   []string
	Label string
	// Addresses are the addresses a name points at, as keys.
	Addresses []string

	// What an inventory says: the first row that lists the asset (the
	// header is row 1), every status its rows give it, the organization
	// that owns it and a product's version.
	Row      int
	Statuses []string
	Owner    string
	Version  string

	// Expires is when a certificate expires, as an inventory lists it or
	// as Amass holds it; zero is not known.
	Expires time.Time

	// What Amass holds: the asset's type and ID in the Asset Database and
	// when it was first stored and last seen. Versions are the versions
	// of a product Amass sees running. Derived marks an asset
	// Amass knows only through another (an address a name points at that
	// the subject does not hold): it can be matched, and is not reported
	// as the subject's own.
	Type        string
	ID          string
	FirstStored time.Time
	LastSeen    time.Time
	Versions    []string
	Derived     bool
}

// File is an inventory as read.
type File struct {
	// Items are the assets it lists, each once, in the order first listed.
	Items []Item
	// Rows is how many rows it has, and Unread how many of them name no
	// asset of a kind that is compared.
	Rows   int
	Unread int
	// Owned marks an inventory whose addresses and networks are all the
	// subject's, as a cloud account's are: one Amass does not hold is not
	// seen, wherever it is, never outside the subject.
	Owned bool
	// Columns are the columns read, by what each holds: a kind's name, or
	// port, protocol, version, expires, owner, status, kind and asset.
	Columns map[string][]string
}

// maxInventory is the most of a file that is read.
const maxInventory = 512 << 20

// Formats an inventory is read in.
const (
	FormatCSV  = "csv"
	FormatJSON = "json"
)

// Roles lists what a column can hold: the kinds, then the other columns.
func Roles() []string {
	var out []string
	for _, k := range Kinds() {
		out = append(out, string(k))
	}
	return append(out, colPort, colProtocol, colVersion, colExpires, colOwner, colStatus, colKind, colAsset)
}

// ParseColumns reads the columns a user names, "name=Host Name,owner=Dept":
// what a column holds (Roles), then its header as the file writes it.
func ParseColumns(spec string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		role, column, ok := strings.Cut(pair, "=")
		role, column = strings.ToLower(strings.TrimSpace(role)), strings.TrimSpace(column)
		if !ok || column == "" {
			return nil, fmt.Errorf("columns %q: write what the column holds, =, and its header (name=Host Name)", pair)
		}
		known := false
		for _, r := range Roles() {
			known = known || r == role
		}
		if !known {
			return nil, fmt.Errorf("columns: %q is not something a column holds: use %s", role, strings.Join(Roles(), ", "))
		}
		out[role] = column
	}
	return out, nil
}

// header is a column's name as the lists of names have it: lower case,
// words joined by "_".
func header(h string) string {
	return strings.Join(words(strings.TrimPrefix(h, "\xef\xbb\xbf")), "_")
}

// Read reads an inventory: CSV with a header row, or JSON (an array of
// objects, an object holding one under result, results, data or items, or
// an object a line). format is FormatCSV or FormatJSON, or empty to tell
// from how the file begins. columns names columns the user chose
// (ParseColumns); the others are found by their headers.
func Read(r io.Reader, format string, columns map[string]string) (File, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInventory+1))
	if err != nil {
		return File{}, err
	}
	if len(data) > maxInventory {
		return File{}, fmt.Errorf("the inventory is larger than %d MB", maxInventory>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if format == "" {
		format = FormatCSV
		if t := bytes.TrimSpace(data); len(t) > 0 && (t[0] == '[' || t[0] == '{') {
			format = FormatJSON
		}
	}

	var headers []string
	var rows []map[string]string
	switch format {
	case FormatCSV:
		headers, rows, err = readCSV(data)
	case FormatJSON:
		headers, rows, err = readJSON(data)
	default:
		return File{}, fmt.Errorf("inventory format %q: use %s or %s", format, FormatCSV, FormatJSON)
	}
	if err != nil {
		return File{}, err
	}

	cols, err := findColumns(headers, columns)
	if err != nil {
		return File{}, err
	}
	out := File{Rows: len(rows), Columns: cols}
	if len(cols) == 0 {
		return out, fmt.Errorf("no column of the inventory was recognized (its columns: %s); name them with "+
			"-columns, such as name=<header>", strings.Join(headers, ", "))
	}
	at := map[string]int{}
	for i, row := range rows {
		items := rowItems(row, cols)
		if len(items) == 0 {
			out.Unread++
		}
		for _, it := range items {
			it.Row = i + 2
			if format == FormatJSON {
				it.Row = i + 1
			}
			id := string(it.Kind) + "\x00" + it.Key
			if j, ok := at[id]; ok {
				merge(&out.Items[j], it)
				continue
			}
			at[id] = len(out.Items)
			out.Items = append(out.Items, it)
		}
	}
	return out, nil
}

// merge adds what a later row says of an asset to what an earlier one did.
func merge(into *Item, it Item) {
	for _, a := range it.Addresses {
		into.Addresses = addOnce(into.Addresses, a)
	}
	for _, s := range it.Statuses {
		into.Statuses = addOnce(into.Statuses, s)
	}
	if into.Owner == "" {
		into.Owner = it.Owner
	}
	if into.Version == "" {
		into.Version = it.Version
	}
	if into.Expires.IsZero() {
		into.Expires = it.Expires
	}
}

func addOnce(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// readCSV reads a header row and the rows under it.
func readCSV(data []byte) ([]string, []map[string]string, error) {
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	records, err := cr.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("the inventory is not CSV: %w", err)
	}
	if len(records) == 0 {
		return nil, nil, errors.New("the inventory is empty")
	}
	headers := records[0]
	rows := make([]map[string]string, 0, len(records)-1)
	for _, rec := range records[1:] {
		row := make(map[string]string, len(headers))
		for i, cell := range rec {
			if i < len(headers) {
				row[headers[i]] = cell
			}
		}
		rows = append(rows, row)
	}
	return headers, rows, nil
}

// readJSON reads objects: an array of them, an object that holds one, or
// an object a line. A field that is itself an object (as an IPAM or a CMDB
// writes a reference) is read as its display value, value, name or address.
func readJSON(data []byte) ([]string, []map[string]string, error) {
	var objects []map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		var v any
		if err := dec.Decode(&v); err == io.EOF {
			break
		} else if err != nil {
			return nil, nil, fmt.Errorf("the inventory is not JSON: %w", err)
		}
		switch t := v.(type) {
		case []any:
			objects = append(objects, objectsOf(t)...)
		case map[string]any:
			wrapped := false
			for _, key := range []string{"result", "results", "data", "items"} {
				if list, ok := t[key].([]any); ok {
					objects, wrapped = append(objects, objectsOf(list)...), true
					break
				}
			}
			if !wrapped {
				objects = append(objects, t)
			}
		}
	}

	seen := map[string]bool{}
	var headers []string
	rows := make([]map[string]string, 0, len(objects))
	for _, o := range objects {
		row := make(map[string]string, len(o))
		for k, v := range o {
			if s := scalar(v); s != "" {
				row[k] = s
			}
			if !seen[k] {
				seen[k] = true
				headers = append(headers, k)
			}
		}
		rows = append(rows, row)
	}
	sort.Strings(headers)
	return headers, rows, nil
}

func objectsOf(list []any) []map[string]any {
	var out []map[string]any
	for _, e := range list {
		if o, ok := e.(map[string]any); ok {
			out = append(out, o)
		}
	}
	return out
}

// scalar is a JSON value as a cell: text and numbers as written, a list's
// values joined, and an object's display value, value, name or address.
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return fmt.Sprint(t)
	case []any:
		var parts []string
		for _, e := range t {
			if s := scalar(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ";")
	case map[string]any:
		for _, key := range []string{"display_value", "value", "name", "address", "label"} {
			if s, ok := t[key].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// findColumns says which of the headers hold what: the columns the user
// named, and for what they named none the headers known for it.
func findColumns(headers []string, named map[string]string) (map[string][]string, error) {
	byName := map[string][]string{}
	for _, h := range headers {
		byName[header(h)] = append(byName[header(h)], h)
	}
	known := map[string][]string{}
	for _, ki := range kinds {
		known[string(ki.kind)] = ki.headers
	}
	for role, list := range attributeHeaders {
		known[role] = list
	}

	out := map[string][]string{}
	taken := map[string]bool{}
	for role, column := range named {
		found := byName[header(column)]
		if len(found) == 0 {
			return nil, fmt.Errorf("the inventory has no column %q (its columns: %s)", column, strings.Join(headers, ", "))
		}
		out[role] = found
		for _, h := range found {
			taken[h] = true
		}
	}
	for _, role := range Roles() {
		if _, ok := named[role]; ok {
			continue
		}
		for _, alias := range known[role] {
			for _, h := range byName[alias] {
				if !taken[h] {
					out[role] = append(out[role], h)
					taken[h] = true
				}
			}
		}
	}
	return out, nil
}

// values are a row's values in the columns that hold a thing, a cell that
// lists several split into each when the thing cannot hold what divides
// them.
func values(row map[string]string, cols map[string][]string, role string, divide string) []string {
	var out []string
	for _, h := range cols[role] {
		cell := strings.TrimSpace(row[h])
		if cell == "" {
			continue
		}
		if divide == "" {
			out = append(out, cell)
			continue
		}
		for _, part := range strings.FieldsFunc(cell, func(r rune) bool { return strings.ContainsRune(divide, r) }) {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// What divides the values of a cell that lists several.
const (
	listMarks  = ",;|\n"
	listSpaces = ",;|\n \t"
)

// first is the first value of a row in the columns that hold a thing.
func first(row map[string]string, cols map[string][]string, role string) string {
	if v := values(row, cols, role, ""); len(v) > 0 {
		return v[0]
	}
	return ""
}

// rowItems are the assets a row names. A row that names a host with a port
// also names the service there; an address beside a name is where the name
// points; an organization beside another asset owns it, and alone is the
// asset.
func rowItems(row map[string]string, cols map[string][]string) []Item {
	var items []Item
	add := func(k Kind, value string) *Item {
		key, ok := Key(k, value)
		if !ok {
			return nil
		}
		for i := range items {
			if items[i].Kind == k && items[i].Key == key {
				return &items[i]
			}
		}
		items = append(items, Item{Kind: k, Key: key, Label: strings.TrimSpace(value)})
		return &items[len(items)-1]
	}

	// the plain layout: a kind and the asset
	if k := Kind(strings.ToLower(first(row, cols, colKind))); k != "" {
		if _, ok := info(k); ok {
			add(k, first(row, cols, colAsset))
		}
	}

	var hosts, addresses []string
	for _, v := range values(row, cols, string(Address), listSpaces) {
		if it := add(Address, v); it != nil {
			addresses = append(addresses, it.Key)
			hosts = append(hosts, it.Key)
		}
	}
	for _, v := range values(row, cols, string(Name), listSpaces) {
		// a column of hosts holds addresses too
		if it := add(Address, v); it != nil {
			addresses = append(addresses, it.Key)
			hosts = append(hosts, it.Key)
			continue
		}
		if it := add(Name, v); it != nil {
			hosts = append(hosts, it.Key)
		}
	}
	for i := range items {
		if items[i].Kind == Name {
			for _, a := range addresses {
				items[i].Addresses = addOnce(items[i].Addresses, a)
			}
		}
	}
	for _, k := range []Kind{Network, Domain, ASN, Service, Bucket, Account} {
		for _, v := range values(row, cols, string(k), listSpaces) {
			add(k, v)
		}
	}
	for _, k := range []Kind{Certificate, URL} {
		for _, v := range values(row, cols, string(k), listMarks) {
			add(k, v)
		}
	}
	for _, port := range values(row, cols, colPort, listSpaces) {
		for _, host := range hosts {
			if key, ok := serviceKey(host, first(row, cols, colProtocol), port); ok {
				add(Service, key)
			}
		}
	}
	for _, v := range values(row, cols, string(Software), "") {
		add(Software, v)
	}
	// a row's version is its products', and its expiry its certificates',
	// in either layout
	version := first(row, cols, colVersion)
	expires, _ := ParseDate(first(row, cols, colExpires))
	for i := range items {
		switch items[i].Kind {
		case Software:
			items[i].Version = version
		case Certificate:
			items[i].Expires = expires
		}
	}

	owner := first(row, cols, colOwner)
	if len(items) == 0 {
		add(Organization, owner)
		owner = ""
	}
	var statuses []string
	for _, s := range values(row, cols, colStatus, "") {
		statuses = addOnce(statuses, strings.ToLower(s))
	}
	for i := range items {
		items[i].Owner, items[i].Statuses = owner, statuses
	}
	return items
}

// dateLayouts are the ways a date is read: with a time or without, as
// inventories and certificate tools write them. A date with slashes is
// left unread, as it can be read two ways.
var dateLayouts = []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05",
	"2006-01-02 15:04:05 MST", "2006-01-02", "Jan _2 15:04:05 2006 MST", "Jan _2 2006", "2 Jan 2006",
	"January 2, 2006"}

// ParseDate reads a date as an inventory writes it; ok is false for one
// that is empty or not read.
func ParseDate(v string) (t time.Time, ok bool) {
	v = strings.Join(strings.Fields(v), " ")
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
