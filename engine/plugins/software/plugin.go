// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package software stores the software a service names as the service's
// Product and ProductRelease assets (Service --product_used-->). It reads
// only what a probe already stored on the Service: its type, the banner it
// sent and its response headers. It asks nothing of the service. The
// product fingerprint catalog identifies the software, as the services lens
// does when asked (lens.ServiceProducts), and a product is stored when the
// vulnerability catalog gives it a CPE name.
package software

import (
	"errors"
	"log/slog"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/product"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	oam "github.com/owasp-amass/open-asset-model"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

type software struct {
	name   string
	log    *slog.Logger
	source *et.Source
}

// NewSoftware returns the plugin that stores the software services name.
func NewSoftware() et.Plugin {
	return &software{
		name: "Software",
		// what a server says of itself, which it can hide or fake
		source: &et.Source{Name: "Software", Confidence: 80},
	}
}

func (s *software) Name() string {
	return s.name
}

func (s *software) Start(r et.Registry) error {
	s.log = r.Log().WithGroup("plugin").With("name", s.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       s,
		Name:         s.name + "-Handler",
		Position:     45,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.Product), string(oam.ProductRelease)},
		EventType:    oam.Service,
		Callback:     s.check,
	}); err != nil {
		return err
	}

	s.log.Info("Plugin started")
	return nil
}

func (s *software) Stop() {
	s.log.Info("Plugin stopped")
}

func (s *software) check(e *et.Event) error {
	serv, ok := e.Entity.Asset.(*oamplat.Service)
	if !ok {
		return errors.New("failed to extract the Service asset")
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Service), string(oam.Product), s.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, s.source, since) {
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, s.source)

	found := lens.ServiceProducts(serv.Type, serv.Output, serv.Attributes)
	if len(found) == 0 {
		return nil
	}
	linked, ents := product.LinkUsed(e.Session, e.Entity, found, s.source)
	for _, ent := range ents {
		_ = e.Dispatcher.DispatchEvent(&et.Event{Name: ent.Asset.Key(), Entity: ent, Session: e.Session})
	}
	if linked > 0 {
		e.Session.Log().Info("software of a service stored", "service", serv.ID, "identified", len(found),
			"stored", linked, slog.Group("plugin", "name", s.name, "handler", s.name+"-Handler"))
	}
	return nil
}
