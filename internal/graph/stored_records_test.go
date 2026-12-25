// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"testing"
	"time"

	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// propertyGraph is a graph of one asset with the properties, each last seen a
// day after the one before.
type propertyGraph struct {
	Graph
	props []*oamgen.SimpleProperty
}

func (g propertyGraph) Evidence(context.Context, string, int) ([]Evidence, error) {
	var out []Evidence
	for i, p := range g.props {
		out = append(out, Evidence{Property: p, LastSeen: time.Date(2026, 10, 1+i, 0, 0, 0, 0, time.UTC)})
	}
	return out, nil
}

func property[T AircraftInfo | VisitMonth | MergerFiling](t *testing.T, name string, v T) *oamgen.SimpleProperty {
	t.Helper()
	value, err := EncodeProperty(v)
	if err != nil {
		t.Fatal(err)
	}
	return &oamgen.SimpleProperty{PropertyName: name, PropertyValue: value}
}
