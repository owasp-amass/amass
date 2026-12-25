// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"encoding/json"
	"slices"
)

// EncodeProperty renders a record as the value of the property that stores it.
func EncodeProperty[T AircraftInfo | VisitMonth | MergerFiling](v T) (string, error) {
	data, err := json.Marshal(v)
	return string(data), err
}

// recordEvidence bounds how many of an asset's properties are read for the
// records among them.
const recordEvidence = 500

// records returns the asset's stored records of a property that are valid,
// the last seen first.
func records[T any](ctx context.Context, g Graph, id, property string, valid func(T) bool) ([]T, error) {
	evidence, err := g.Evidence(ctx, id, recordEvidence)
	if err != nil {
		return nil, err
	}
	evidence = slices.Clone(evidence) // the graph may keep its own
	slices.SortStableFunc(evidence, func(a, b Evidence) int { return b.LastSeen.Compare(a.LastSeen) })

	var out []T
	for _, ev := range evidence {
		data, err := json.Marshal(ev.Property)
		if err != nil {
			continue
		}
		var p struct {
			Name  string `json:"property_name"`
			Value string `json:"property_value"`
		}
		if json.Unmarshal(data, &p) != nil || p.Name != property {
			continue
		}
		var v T
		if json.Unmarshal([]byte(p.Value), &v) == nil && valid(v) {
			out = append(out, v)
		}
	}
	return out, nil
}
