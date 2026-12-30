// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A lens's report as tables: report_tables.json says which of its parts
// are numbers and which are tables, and what their columns are called, so a
// page can show any lens and none needs a drawing of its own.

// ReportColumn is one column of a table, or a single value of a report.
type ReportColumn struct {
	Path  string `json:"path"`
	Title string `json:"title"`
	// Kind says how its values read; see the catalog's _about.
	Kind string `json:"kind,omitempty"`
	// ID is where the asset is that a value stands for, and Find marks
	// names that can be looked up.
	ID   string `json:"id,omitempty"`
	Find bool   `json:"find,omitempty"`
	// Gather puts rows that differ in this column alone in one row: list
	// keeps each of its values, and most the highest.
	Gather string `json:"gather,omitempty"`
	// Values words the values of a column of codes.
	Values map[string]string `json:"values,omitempty"`
}

type reportTableRule struct {
	Path    string         `json:"path"`
	Title   string         `json:"title"`
	About   string         `json:"about,omitempty"`
	Columns []ReportColumn `json:"columns"`
	Fold    *ReportFold    `json:"fold,omitempty"`
	// Evidence is where a row has the paths of stored assets it rests on,
	// and Key what a page tells the row by.
	Evidence string `json:"evidence,omitempty"`
	Key      string `json:"key,omitempty"`
}

// ReportFold shows a table's rows folded: those alike in the columns By are
// one, which lists their values of the column Places and opens to all of
// them. Same are the columns shown beside it when every one of them agrees.
// Columns are named by path.
type ReportFold struct {
	By     []string `json:"by"`
	Places string   `json:"places"`
	Same   []string `json:"same,omitempty"`
}

// ReportChart draws a table's rows above it; see the catalog's _about.
type ReportChart struct {
	Title string `json:"title"`
	// Kind is one of the chart kinds, Table the path of the table drawn, and
	// Label, Value and Color the paths of its columns.
	Kind  string   `json:"kind"`
	Table string   `json:"table"`
	Label []string `json:"label"`
	Value string   `json:"value,omitempty"`
	Color string   `json:"color,omitempty"`
	// Of is the column of what Value is missing from.
	Of string `json:"of,omitempty"`
	// Filters is what a click narrows, when it is not the table drawn.
	Filters *ReportFilter `json:"filters,omitempty"`
}

// ReportFilter names a table and the column a label is looked for in.
type ReportFilter struct {
	Table  string `json:"table"`
	Column string `json:"column"`
}

// The kinds of chart a report draws.
const (
	reportBars  = "bars"
	reportShare = "share"
	reportDates = "dates"
	reportYears = "years"
	reportCover = "cover"
)

// ReportRule is how one lens's report is shown.
type ReportRule struct {
	Lens  string `json:"lens"`
	Title string `json:"title"`
	// Part is the part of the menu it is under, and About what it answers.
	Part  string `json:"part"`
	About string `json:"about"`
	// NeedsOther marks a report about two subjects.
	NeedsOther bool              `json:"needs_other,omitempty"`
	Numbers    []ReportColumn    `json:"numbers,omitempty"`
	Charts     []ReportChart     `json:"charts,omitempty"`
	Tables     []reportTableRule `json:"tables"`
	LeftOut    []string          `json:"left_out,omitempty"`
}

var reportTablesJSON = semantics.File("report_tables.json")

var loadReportTables = sync.OnceValue(func() []ReportRule {
	var c struct {
		License string       `json:"_license"`
		About   string       `json:"_about"`
		Reports []ReportRule `json:"reports"`
	}
	if err := graph.DecodeStrict(reportTablesJSON, &c); err != nil {
		panic("report_tables.json: " + err.Error())
	}
	return c.Reports
})

// ReportRules are the reports a page can show, in the order of its menu.
func ReportRules() []ReportRule { return loadReportTables() }

// ReportTable is one table of a report.
type ReportTable struct {
	Path    string         `json:"path"`
	Title   string         `json:"title"`
	About   string         `json:"about,omitempty"`
	Columns []ReportColumn `json:"columns"`
	Rows    []ReportRow    `json:"rows"`
	// Total is how many rows there are when not all are given.
	Total int         `json:"total,omitempty"`
	Fold  *ReportFold `json:"fold,omitempty"`
}

// ReportRow is a row: a value for each column, and the ID of the asset a
// value stands for, by the column's place.
type ReportRow struct {
	Cells []any          `json:"cells"`
	IDs   map[int]string `json:"ids,omitempty"`
	// Evidence is the stored assets the row rests on, each a path of IDs
	// that ends at what it is about.
	Evidence [][]string `json:"evidence,omitempty"`
	Key      string     `json:"key,omitempty"`
}

// maxRowEvidence bounds the paths of a row.
const maxRowEvidence = 60

// evidenceOf reads a row's paths.
func evidenceOf(t reportTableRule, row map[string]any) [][]string {
	if t.Evidence == "" {
		return nil
	}
	var out [][]string
	for _, p := range listOf(row[t.Evidence]) {
		var ids []string
		for _, id := range listOf(p) {
			if s, _ := id.(string); s != "" {
				ids = append(ids, s)
			}
		}
		if len(ids) > 0 && len(out) < maxRowEvidence {
			out = append(out, ids)
		}
	}
	return out
}

// ReportNumber is a single value of a report.
type ReportNumber struct {
	Title string `json:"title"`
	Kind  string `json:"kind,omitempty"`
	Value any    `json:"value"`
}

// ReportView is a lens's report as numbers and tables.
type ReportView struct {
	Lens    string         `json:"lens"`
	Title   string         `json:"title"`
	About   string         `json:"about"`
	Owners  []string       `json:"owners"`
	Numbers []ReportNumber `json:"numbers"`
	Charts  []ReportChart  `json:"charts,omitempty"`
	Tables  []ReportTable  `json:"tables"`
	// Partial says which limit cut the report short.
	Partial string `json:"partial,omitempty"`
}

// ReportSeverities are the severities a value can have, worst first.
var reportSeverities = []string{"critical", "high", "medium", "low", "info", "none"}

// ViewReport shows a lens's report as its catalog entry says, up to most
// rows of each table. Tables and columns that hold nothing are left out.
func ViewReport(name string, report any, most int) (ReportView, error) {
	rules := loadReportTables()
	at := slices.IndexFunc(rules, func(r ReportRule) bool { return r.Lens == name })
	if at < 0 {
		return ReportView{}, fmt.Errorf("there is no report %q", name)
	}
	rule := rules[at]
	raw, err := json.Marshal(report)
	if err != nil {
		return ReportView{}, err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return ReportView{}, err
	}

	if more, ok := report.(viewedRows); ok {
		maps.Copy(root, more.viewRows())
	}

	out := ReportView{Lens: rule.Lens, Title: rule.Title, About: rule.About, Owners: []string{},
		Numbers: []ReportNumber{}, Tables: []ReportTable{}}
	for _, o := range listOf(root["owners"]) {
		out.Owners = append(out.Owners, fmt.Sprint(o))
	}
	if cut, _ := root["truncated"].(bool); cut {
		out.Partial, _ = root["reason"].(string)
	}
	org := reportOrg(root)
	for _, n := range rule.Numbers {
		if v := reportCell(n, root, root); v != nil && v != 0.0 {
			out.Numbers = append(out.Numbers, ReportNumber{Title: n.Title, Kind: n.Kind, Value: v})
		}
	}
	for _, t := range rule.Tables {
		if table, ok := viewTable(t, root, most); ok {
			table.Title = strings.ReplaceAll(table.Title, orgToken, org)
			for i := range table.Columns {
				table.Columns[i].Title = strings.ReplaceAll(table.Columns[i].Title, orgToken, org)
			}
			out.Tables = append(out.Tables, table)
		}
	}
	for _, c := range rule.Charts {
		if slices.ContainsFunc(out.Tables, func(t ReportTable) bool { return t.Path == c.Table }) {
			c.Title = strings.ReplaceAll(c.Title, orgToken, org)
			out.Charts = append(out.Charts, c)
		}
	}
	return out, nil
}

// orgToken stands in the catalog's words for the organization a report is
// about.
const orgToken = "{org}"

// reportOrg names it: the subject, or the one organization its domain
// belongs to, as selfName does.
func reportOrg(root map[string]any) string {
	var a graph.Asset
	if raw, err := json.Marshal(root["root"]); err == nil {
		_ = json.Unmarshal(raw, &a)
	}
	if owners := listOf(root["owners"]); a.Type != "Organization" && len(owners) == 1 {
		return fmt.Sprint(owners[0])
	}
	if label := graph.AssetLabel(a); label != "" {
		return label
	}
	return "the organization"
}

// viewedRows is a report that gives a page rows its JSON leaves out.
type viewedRows interface{ viewRows() map[string]any }

func viewTable(t reportTableRule, root map[string]any, most int) (ReportTable, bool) {
	rows := reportRows(root[t.Path])
	if len(rows) == 0 {
		return ReportTable{}, false
	}
	cells := make([][]any, len(rows))
	for i, row := range rows {
		cells[i] = make([]any, len(t.Columns))
		for j, c := range t.Columns {
			cells[i][j] = reportCell(c, row, root)
		}
	}
	rows, cells = gatherRows(t.Columns, rows, cells)

	out := ReportTable{Path: t.Path, Title: t.Title, About: t.About, Fold: t.Fold, Rows: make([]ReportRow, 0, min(most, len(rows)))}
	if len(rows) > most {
		out.Total, rows, cells = len(rows), rows[:most], cells[:most]
	}
	holds := make([]bool, len(t.Columns))
	for _, row := range cells {
		for j, v := range row {
			holds[j] = holds[j] || v != nil
		}
	}
	for j, c := range t.Columns {
		if holds[j] {
			c.Values, c.Gather = nil, "" // the cells hold the words, gathered
			out.Columns = append(out.Columns, c)
		}
	}
	for i, row := range rows {
		r := ReportRow{Cells: make([]any, 0, len(out.Columns)), Evidence: evidenceOf(t, row)}
		if t.Key != "" {
			r.Key, _ = row[t.Key].(string)
		}
		for j, c := range t.Columns {
			if !holds[j] {
				continue
			}
			path := c.ID
			if c.Kind == "asset" {
				path = c.Path + ".id"
			}
			if id, ok := valueAt(row, path).(string); ok && path != "" && id != "" && cells[i][j] != nil {
				if r.IDs == nil {
					r.IDs = map[int]string{}
				}
				r.IDs[len(r.Cells)] = id
			}
			r.Cells = append(r.Cells, cells[i][j])
		}
		out.Rows = append(out.Rows, r)
	}
	return out, len(out.Columns) > 0
}
