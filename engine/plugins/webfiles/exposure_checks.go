// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/leaks"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
)

// exposureChecks asks each live web host in scope for the well-known paths
// that expose source control, environment files and server internals
// (semantics exposure_checks.json), only when options.exposure_checks is on.
// A path whose answer matches its check is stored as its URL with the
// exposure property naming the kind, and the answer is read by the secret
// scanner, which seals any credential in it.
type exposureChecks struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.ExposureChecks
	secrets *leaks.Recorder
}

// NewExposureChecks returns the plugin that runs the exposure checks.
func NewExposureChecks() et.Plugin {
	source := &et.Source{Name: "Exposure-Checks", Confidence: 90}
	return &exposureChecks{
		name:    "Exposure-Checks",
		source:  source,
		secrets: leaks.NewRecorder("Exposure-Checks", source),
	}
}

func (x *exposureChecks) Name() string { return x.name }

func (x *exposureChecks) Start(r et.Registry) error {
	x.log = r.Log().WithGroup("plugin").With("name", x.name)
	x.catalog = semantics.ExposureChecksCatalog()

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       x,
		Name:         x.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.Identifier)},
		EventType:    oam.Service,
		Callback:     x.check,
	}); err != nil {
		return err
	}

	x.log.Info("Plugin started")
	return nil
}

func (x *exposureChecks) Stop() { x.log.Info("Plugin stopped") }

func (x *exposureChecks) check(e *et.Event) error {
	if !e.Session.Config().ExposureChecks() {
		return nil
	}
	host, err := support.WebHostToCheck(e, oam.URL, x.source, x.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, x.source)
	defer ck.Done()

	for _, ch := range x.catalog.Checks {
		raw := "https://" + host + ch.Path
		body, err := support.ProbeBody(e, host, raw, x.catalog.MaxBytes)
		ck.Saw(err)
		if err != nil || !ch.Matches(body) {
			continue
		}
		x.store(e, host, raw, ch, body)
	}
	return nil
}

// store records the exposed path's URL, joined to its host, with its kind,
// and what credentials its answer discloses.
func (x *exposureChecks) store(e *et.Event, host, raw string, ch semantics.ExposureCheck, body []byte) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	ent := support.StoreHostFile(ctx, e.Session, raw, host, x.source)
	if ent != nil {
		support.AddProperty(ctx, e.Session, ent, semantics.ExposureProperty, ch.Kind, x.source)
	}
	cancel()
	if ent == nil {
		return
	}
	x.secrets.Record(e, ent, string(body))
	e.Session.Log().Info("exposed path found", "url", raw, "kind", ch.Kind,
		slog.Group("plugin", "name", x.name, "handler", x.name+"-Handler"))
}
