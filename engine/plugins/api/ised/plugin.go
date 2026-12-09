// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ised reads who holds the license of a Canadian broadcast station
// from Innovation, Science and Economic Development Canada's broadcasting
// database extract, for an Organization whose name is the station's call
// sign and band (CXXX-FM, CXXX-TV, CXXX-AM), and stores it as the
// regulator states it: the licensee Organization --org_unit--> the station.
// It is the Canadian counterpart of the FCC source.
//
// The source is keyless and runs by default. The extract is one ZIP file,
// downloaded when a station is first looked up and kept for a week (see
// semantics/ised_stations.json); an organization whose name is not a call
// sign costs nothing.
package ised

import (
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type ised struct {
	name     string
	dir      string
	source   *et.Source
	log      *slog.Logger
	licensee *licensee

	// the licensees by call sign, read from the extract at path when it was
	// last modified at loaded
	mu       sync.Mutex
	index    map[string]string
	loadedAt int64
}

type licensee struct {
	name   string
	plugin *ised
}

// NewISED returns the Canadian broadcast licensee collector.
func NewISED() et.Plugin {
	return &ised{
		name: "ISED-Broadcasting",
		dir:  filepath.Join(os.TempDir(), "amass-ised"),
		source: &et.Source{
			Name: "ISED-Broadcasting",
			// The regulator's own record; the station is matched by its
			// exact call sign.
			Confidence: 90,
		},
	}
}

func (p *ised) Name() string { return p.name }

func (p *ised) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	p.licensee = &licensee{name: p.name + "-Licensee-Handler", plugin: p}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.licensee.name,
		Position:     42,
		Exclusive:    false,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Organization)},
		EventType:    oam.Organization,
		Callback:     p.licensee.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *ised) Stop() { p.log.Info("Plugin stopped") }
