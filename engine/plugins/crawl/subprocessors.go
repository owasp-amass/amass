// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/net/html"
)

// subprocessors stores the third parties a page lists as its publisher's
// subprocessors, each as an Organization the page's URL names
// (URL --subprocessor--> Organization; semantics subprocessors.json).
func (s *store) subprocessors(ctx context.Context, urlent *dbt.Entity, pg Page) {
	if !strings.Contains(strings.ToLower(pg.ContentType), "html") {
		return
	}
	u, err := url.Parse(pg.URL)
	if err != nil {
		return
	}
	c := semantics.SubprocessorCatalog()
	if !c.IsSubprocessorPage(pg.Title, u.Path) {
		return
	}

	names := subprocessorNames(pg.Body, c)
	stored := 0
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		if _, err := org.CreateOrgAsset(s.e.Session, urlent, &oamgen.SimpleRelation{Name: semantics.SubprocessorRelation},
			&oamorg.Organization{Name: name}, s.p.source); err == nil {
			stored++
		}
	}
	s.e.Session.Log().Info("subprocessor list read", "url", pg.URL, "names", len(names), "stored", stored,
		slog.Group("plugin", "name", s.p.name, "handler", s.p.name+"-Handler"))
}

// subprocessorNames returns the names a page's tables list under the column
// that names subprocessors, each once, in order, at most the catalog's
// max_names.
func subprocessorNames(body []byte, c semantics.Subprocessors) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range htmlTables(body) {
		header, rows := tableHeader(t)
		col := nameColumn(header, c.NameColumns)
		if col < 0 {
			continue
		}
		for _, row := range rows {
			if col >= len(row) {
				continue
			}
			name := row[col]
			key := strings.ToLower(name)
			if name == "" || len(name) > c.MaxNameLength || key == strings.ToLower(header[col]) || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, name)
			if len(out) >= c.MaxNames {
				return out
			}
		}
	}
	return out
}

// nameColumn returns the first header cell holding a term of terms, the
// terms tried in their order, or -1.
func nameColumn(header []string, terms []string) int {
	for _, term := range terms {
		for i, h := range header {
			if strings.Contains(strings.ToLower(h), term) {
				return i
			}
		}
	}
	return -1
}

// tableCell is a cell's text and whether it was a header cell.
type tableCell struct {
	text   string
	header bool
}

// tableHeader returns a table's header, the first row whose cells are all
// header cells or else its first row, as text, and the rows after it.
func tableHeader(rows [][]tableCell) ([]string, [][]string) {
	at := 0
	for i, r := range rows {
		all := len(r) > 0
		for _, c := range r {
			all = all && c.header
		}
		if all {
			at = i
			break
		}
	}
	text := func(r []tableCell) []string {
		out := make([]string, len(r))
		for i, c := range r {
			out[i] = c.text
		}
		return out
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var rest [][]string
	for _, r := range rows[at+1:] {
		rest = append(rest, text(r))
	}
	return text(rows[at]), rest
}

// htmlTables returns the rows of each table of a page, each cell's text with
// its whitespace collapsed. A table within a table is read as its own, and
// its text is not the outer cell's.
func htmlTables(body []byte) [][][]tableCell {
	type open struct {
		rows [][]tableCell
		cell *strings.Builder
		head bool
	}
	var done [][][]tableCell
	var stack []*open
	z := html.NewTokenizer(bytes.NewReader(body))
	closeCell := func(t *open) {
		if t.cell == nil {
			return
		}
		if len(t.rows) == 0 {
			t.rows = append(t.rows, nil)
		}
		last := len(t.rows) - 1
		t.rows[last] = append(t.rows[last], tableCell{text: strings.Join(strings.Fields(t.cell.String()), " "),
			header: t.head})
		t.cell = nil
	}
	for {
		switch z.Next() {
		case html.ErrorToken:
			for len(stack) > 0 {
				t := stack[len(stack)-1]
				closeCell(t)
				done = append(done, t.rows)
				stack = stack[:len(stack)-1]
			}
			return done
		case html.StartTagToken, html.SelfClosingTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "table":
				stack = append(stack, &open{})
			case "tr":
				if len(stack) > 0 {
					t := stack[len(stack)-1]
					closeCell(t)
					t.rows = append(t.rows, nil)
				}
			case "td", "th":
				if len(stack) > 0 {
					t := stack[len(stack)-1]
					closeCell(t)
					t.cell, t.head = &strings.Builder{}, string(name) == "th"
				}
			case "br", "p", "div", "li":
				if len(stack) > 0 && stack[len(stack)-1].cell != nil {
					stack[len(stack)-1].cell.WriteByte(' ')
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if len(stack) == 0 {
				continue
			}
			t := stack[len(stack)-1]
			switch string(name) {
			case "td", "th":
				closeCell(t)
			case "table":
				closeCell(t)
				done = append(done, t.rows)
				stack = stack[:len(stack)-1]
			}
		case html.TextToken:
			if len(stack) > 0 && stack[len(stack)-1].cell != nil {
				stack[len(stack)-1].cell.Write(z.Text())
			}
		}
	}
}
