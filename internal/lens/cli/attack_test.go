// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// amass lens attack-paths plans the paths of a stored domain, as text or
// JSON, and refuses a subject it cannot find, a path number below 1 and an
// unknown format.
func TestListAttackPaths(t *testing.T) {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"d": {ID: "d", Type: "FQDN", Key: "acme.example", Content: map[string]any{"name": "acme.example"}},
	}}}
	ctx := context.Background()

	var out bytes.Buffer
	if err := listAttackPaths(ctx, g, "acme.example", "", lens.LensLimits{}, 0, "text", &out); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, "Attack paths of acme.example") || !strings.Contains(text, "A plan only") {
		t.Errorf("text = %s", text)
	}

	out.Reset()
	if err := listAttackPaths(ctx, g, "acme.example", "", lens.LensLimits{}, 0, "json", &out); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Paths  []json.RawMessage `json:"paths"`
		Lenses []json.RawMessage `json:"lenses"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Paths == nil || len(r.Lenses) != 10 {
		t.Errorf("json = %s %v", out.String(), err)
	}

	for name, err := range map[string]error{
		"no subject":  listAttackPaths(ctx, g, "", "", lens.LensLimits{}, 0, "text", &out),
		"not stored":  listAttackPaths(ctx, g, "missing.example", "", lens.LensLimits{}, 0, "text", &out),
		"path 0-1":    listAttackPaths(ctx, g, "acme.example", "", lens.LensLimits{}, -1, "text", &out),
		"bad format":  listAttackPaths(ctx, g, "acme.example", "", lens.LensLimits{}, 0, "xml", &out),
		"json path 9": listAttackPaths(ctx, g, "acme.example", "", lens.LensLimits{}, 9, "json", &out),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}
