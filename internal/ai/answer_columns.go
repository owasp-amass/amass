// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// tableColumns normalizes a planned column chain. It drops leading columns
// that only repeat the row asset (a URL column in a table of URLs), and
// adds a column for each asset type the question mentions that the chain
// leaves out, before the first controller column so that the controller
// describes it (a question naming IP addresses and hosting providers gets
// the IP address column the provider column needs). Mentions come from the
// vocabulary data; the subject's and row's types and Organization (the
// subject or a controller) are never added.
func tableColumns(goal InvestigationGoal, mentioned []string) []lens.TableColumn {
	cols := append([]lens.TableColumn(nil), goal.Columns...)
	for len(cols) > 1 && len(goal.TargetTypes) == 1 && cols[0].Role == lens.ColumnReached &&
		cols[0].Type == goal.TargetTypes[0] {
		cols = cols[1:]
	}

	present := map[string]bool{goal.Subject.Type: true, "Organization": true, "Person": true}
	for _, t := range goal.TargetTypes {
		present[t] = true
	}
	for _, c := range cols {
		present[c.Type] = true
	}

	var missing []lens.TableColumn
	for _, t := range mentioned {
		if !present[t] {
			present[t] = true
			missing = append(missing, lens.TableColumn{Type: t, Role: lens.ColumnReached})
		}
	}
	if len(missing) == 0 {
		return cols
	}

	at := len(cols)
	for i, c := range cols {
		if c.Role == lens.ColumnController {
			at = i
			break
		}
	}

	out := append(append(append([]lens.TableColumn(nil), cols[:at]...), missing...), cols[at:]...)
	if len(out) > lens.TableMaxColumns {
		return cols
	}

	return out
}

// mentionedTypes lists, sorted, the catalog asset types the question names
// through the vocabulary. Longer phrases claim their words first, so "IP
// address" names IPAddress and not also StreetAddress ("address").
func mentionedTypes(question string, schema graph.SchemaCatalog) []string {
	pos := mentionedTypePositions(question, schema)
	out := make([]string, 0, len(pos))
	for t := range pos {
		out = append(out, t)
	}

	sort.Strings(out)
	return out
}

// mentionedTypesInOrder returns the asset types a question mentions in the
// order it mentions them.
func mentionedTypesInOrder(question string, schema graph.SchemaCatalog) []string {
	pos := mentionedTypePositions(question, schema)
	out := make([]string, 0, len(pos))
	for t := range pos {
		out = append(out, t)
	}

	sort.Slice(out, func(i, j int) bool {
		if pos[out[i]] != pos[out[j]] {
			return pos[out[i]] < pos[out[j]]
		}

		return out[i] < out[j]
	})
	return out
}

// mentionedTypePositions finds the asset types a question names through
// their vocabulary aliases, longest alias first, with where each is first
// named.
func mentionedTypePositions(question string, schema graph.SchemaCatalog) map[string]int {
	found := map[string]int{}
	if schema == nil {
		return found
	}

	type alias struct{ words, kind string }
	var aliases []alias
	for kind := range graph.CatalogTypes(schema.Relations(), nil) {
		for _, a := range intentAssetAliases(kind) {
			if n := normalizeSchemaAlias(a); n != "" {
				aliases = append(aliases, alias{words: n, kind: kind})
			}
		}
	}

	sort.Slice(aliases, func(i, j int) bool {
		if len(aliases[i].words) != len(aliases[j].words) {
			return len(aliases[i].words) > len(aliases[j].words)
		}

		return aliases[i].words < aliases[j].words
	})

	text := " " + normalizeSchemaAlias(question) + " "
	for _, a := range aliases {
		needle := " " + a.words + " "
		if i := strings.Index(text, needle); i >= 0 {
			if prev, ok := found[a.kind]; !ok || i < prev {
				found[a.kind] = i
			}

			// Blank the phrase so shorter aliases inside it cannot match.
			text = text[:i+1] + strings.Repeat("#", len(a.words)) + text[i+1+len(a.words):]
		}
	}

	return found
}

// repairRowType fixes a table whose row type an owner cannot control (the
// controller itself, typically) without another model call: the rows become
// the first type the question mentions that an owner can control, as in
// "a table with each website, its IP address and hosting provider".
func repairRowType(goal InvestigationGoal, question string, schema graph.SchemaCatalog) InvestigationGoal {
	k, ok := answerKind(goal.Answer)
	if !ok || k.Name != lens.LensTable || schema == nil {
		return goal
	}
	if len(goal.TargetTypes) == 1 && lens.ControlledReachable(schema, goal.TargetTypes) {
		return goal
	}
	for _, t := range mentionedTypesInOrder(question, schema) {
		if t != "Organization" && lens.ControlledReachable(schema, []string{t}) {
			goal.TargetTypes = []string{t}
			return goal
		}
	}

	return goal
}
