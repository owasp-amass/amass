// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// How a column's values are gathered (ReportColumn.Gather).
const (
	gatherList = "list"
	gatherMost = "most"
)

// gatherRows puts the rows that differ in the gathered columns alone in
// one, at the place of the first, such as the vulnerabilities of one version
// of a program on one host. A table without such a column keeps its rows.
func gatherRows(columns []ReportColumn, rows []map[string]any, cells [][]any) ([]map[string]any, [][]any) {
	if !slices.ContainsFunc(columns, func(c ReportColumn) bool { return c.Gather != "" }) {
		return rows, cells
	}

	var keptRows []map[string]any
	var kept [][]any
	first := map[string]int{}
	for i, row := range cells {
		same := make([]any, 0, 2*len(columns))
		for j, c := range columns {
			if c.Gather == "" {
				same = append(same, row[j], valueAt(rows[i], c.ID))
			}
		}
		raw, _ := json.Marshal(same)
		at, ok := first[string(raw)]
		if !ok {
			first[string(raw)] = len(kept)
			keptRows, kept = append(keptRows, rows[i]), append(kept, row)
			continue
		}
		for j, c := range columns {
			if c.Gather != "" {
				kept[at][j] = gathered(c.Gather, kept[at][j], row[j])
			}
		}
	}
	return keptRows, kept
}

// gathered adds a value to those a cell holds.
func gathered(how string, have, v any) any {
	if v == nil {
		return have
	}
	if how == gatherMost {
		a, _ := have.(float64)
		b, _ := v.(float64)
		return max(a, b)
	}
	all := append(slices.Clone(listOf(have)), scalarsOf(have)...)
	for _, x := range append(slices.Clone(listOf(v)), scalarsOf(v)...) {
		if !slices.Contains(all, x) {
			all = append(all, x)
		}
	}
	if len(all) == 1 {
		return all[0]
	}
	return all
}

// reportRows are the rows of a table's value: a list's items, a plain one
// as the column value, or a map's entries as the columns key and value, the
// largest first.
func reportRows(v any) []map[string]any {
	var out []map[string]any
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			out = append(out, map[string]any{"key": k, "value": x})
		}
		slices.SortFunc(out, func(a, b map[string]any) int {
			x, _ := a["value"].(float64)
			y, _ := b["value"].(float64)
			return cmp.Or(cmp.Compare(y, x), strings.Compare(a["key"].(string), b["key"].(string)))
		})
		return out
	}
	for _, x := range listOf(v) {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		} else {
			out = append(out, map[string]any{"value": x})
		}
	}
	return out
}

func listOf(v any) []any {
	l, _ := v.([]any)
	return l
}

// valueAt is the value at a dotted path: through a list, every item's,
// each once.
func valueAt(v any, path string) any {
	for i, name := range strings.Split(path, ".") {
		if l, ok := v.([]any); ok {
			rest := strings.Join(strings.Split(path, ".")[i:], ".")
			out := []any{}
			for _, x := range l {
				got := valueAt(x, rest)
				for _, y := range append(listOf(got), scalarsOf(got)...) {
					if !slices.Contains(out, y) {
						out = append(out, y)
					}
				}
			}
			return out
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[name]
	}
	return v
}

func scalarsOf(v any) []any {
	switch v.(type) {
	case nil, []any, map[string]any:
		return nil
	}
	return []any{v}
}

// reportCell is a column's value in a row as the page writes it: a text, a
// number, true, a list of texts, or an amount with its currency; nil for
// one that says nothing.
func reportCell(c ReportColumn, row, root map[string]any) any {
	var v any
	if from, ok := strings.CutPrefix(c.Path, "@"); ok {
		// what the report keeps beside the list, by the row's value
		m, _ := root[from].(map[string]any)
		key, _ := row["value"].(string)
		v = m[key]
	} else {
		v = valueAt(row, c.Path)
	}

	switch c.Kind {
	case "asset":
		raw, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		var a graph.Asset
		if json.Unmarshal(raw, &a) != nil || a.ID == "" {
			return nil
		}
		return graph.AssetLabel(a)
	case "code":
		s, _ := v.(string)
		if word := c.Values[s]; word != "" {
			return strings.ReplaceAll(word, orgToken, reportOrg(root))
		}
		v = strings.ReplaceAll(s, "_", " ")
	case "severity":
		all := append(listOf(v), scalarsOf(v)...)
		for _, s := range reportSeverities {
			if slices.ContainsFunc(all, func(x any) bool { return strings.EqualFold(fmt.Sprint(x), s) }) {
				return s
			}
		}
		return nil
	case "most":
		top := 0.0
		for _, x := range append(listOf(v), scalarsOf(v)...) {
			n, _ := x.(float64)
			top = max(top, n)
		}
		v = top
	case "amount":
		currency := row["currency"]
		if currency == nil {
			currency = root["currency"]
		}
		if n, _ := v.(float64); n != 0 {
			return map[string]any{"amount": n, "currency": currency}
		}
		return nil
	case "date":
		s, _ := v.(string)
		if strings.HasPrefix(s, "0001-") {
			return nil
		}
	}

	switch x := v.(type) {
	case nil:
		return nil
	case string:
		if x = strings.TrimSpace(x); x == "" {
			return nil
		}
		return x
	case bool:
		if !x {
			return nil
		}
	case float64:
		if x == 0 && c.Kind != "" {
			return nil
		}
	case []any:
		if len(x) == 0 {
			return nil
		}
	case map[string]any:
		return nil
	}
	return v
}
