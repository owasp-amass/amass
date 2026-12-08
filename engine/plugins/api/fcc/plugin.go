// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package fcc reads who holds the license of a United States FM broadcast
// station from the FCC's FM Query, for an Organization whose name is the
// station's call sign (WXYZ-FM), and stores it as the FCC states it: the
// licensee Organization --org_unit--> the station, with the station's FCC
// facility ID. A college's radio station is then placed under the
// institution that holds its license, on an authority's word.
//
// The source is keyless and runs by default. An organization whose name is
// not a call sign is not looked up, so the cost is one request per station
// the enumeration comes across. See semantics/fcc_stations.json.
package fcc

import (
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"golang.org/x/time/rate"
)

type fcc struct {
	name     string
	fmq      string
	rlimit   *rate.Limiter
	source   *et.Source
	log      *slog.Logger
	licensee *licensee
}

type licensee struct {
	name   string
	plugin *fcc
}

// NewFCC returns the FCC broadcast licensee collector.
func NewFCC() et.Plugin {
	return &fcc{
		name:   "FCC",
		fmq:    loadRules().FMQueryURL,
		rlimit: rate.NewLimiter(rate.Every(2*time.Second), 1),
		source: &et.Source{
			Name: "FCC",
			// The regulator's own license record; the station is matched by
			// its exact call sign.
			Confidence: 90,
		},
	}
}

func (f *fcc) Name() string { return f.name }

func (f *fcc) Start(r et.Registry) error {
	f.log = r.Log().WithGroup("plugin").With("name", f.name)

	f.licensee = &licensee{name: f.name + "-Licensee-Handler", plugin: f}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       f,
		Name:         f.licensee.name,
		Position:     42,
		Exclusive:    false,
		MaxInstances: support.MinHandlerInstances,
		Transforms: []string{
			string(oam.Organization),
			string(oam.Identifier),
		},
		EventType: oam.Organization,
		Callback:  f.licensee.check,
	}); err != nil {
		return err
	}

	f.log.Info("Plugin started")
	return nil
}

func (f *fcc) Stop() { f.log.Info("Plugin stopped") }
