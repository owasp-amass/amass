// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

type retiredSourceRegistry struct {
	et.Registry
	log *slog.Logger
}

func (r *retiredSourceRegistry) Log() *slog.Logger { return r.log }

func (*retiredSourceRegistry) RegisterHandler(*et.Handler) error {
	panic("retired source must not register handlers")
}

func TestBinaryEdgeCompatibility(t *testing.T) {
	var output bytes.Buffer
	r := &retiredSourceRegistry{log: slog.New(slog.NewTextHandler(&output, nil))}
	p := NewBinaryEdge()
	if p.Name() != "BinaryEdge" {
		t.Fatalf("unexpected plugin name: %s", p.Name())
	}
	if err := p.Start(r); err != nil {
		t.Fatal(err)
	}
	p.Stop()
	if !strings.Contains(output.String(), "level=WARN") || !strings.Contains(output.String(), "discontinued") {
		t.Fatalf("expected retirement warning, got %q", output.String())
	}
}
