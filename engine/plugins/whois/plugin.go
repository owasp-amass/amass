// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"golang.org/x/time/rate"
)

type whois struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	fqdn   *fqdnLookup
	domrec *domrec
	source *et.Source
}

func NewWHOIS() et.Plugin {
	limit := rate.Every(5 * time.Second)

	return &whois{
		name:   "WHOIS",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "WHOIS",
			Confidence: 90,
		},
	}
}

func (w *whois) Name() string {
	return w.name
}

func (w *whois) Start(r et.Registry) error {
	w.log = r.Log().WithGroup("plugin").With("name", w.name)

	w.fqdn = &fqdnLookup{
		name:   w.name + "-FQDN-Handler",
		plugin: w,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:   w,
		Name:     w.fqdn.name,
		Position: 14,
		// Shares the stage with the RDAP domain handler: WHOIS and RDAP are
		// peer registration sources that both enrich the apex DomainRecord,
		// so neither is exclusive at this position.
		Exclusive:    false,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.DomainRecord)},
		EventType:    oam.FQDN,
		Examines:     true,
		Callback:     w.fqdn.check,
	}); err != nil {
		return err
	}

	w.domrec = &domrec{
		name:   w.name + "-Domain-Record-Handler",
		plugin: w,
		transforms: []string{
			string(oam.FQDN),
			string(oam.URL),
			string(oam.ContactRecord),
			string(oam.Person),
			string(oam.Organization),
			string(oam.StreetAddress),
			string(oam.Identifier),
			string(oam.Phone),
		},
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:   w,
		Name:     w.domrec.name,
		Position: 2,
		// Peer of the RDAP DomainRecord handler at this stage; both enrich
		// the record from their own source, so neither is exclusive.
		Exclusive:    false,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   w.domrec.transforms,
		EventType:    oam.DomainRecord,
		Examines:     true,
		Callback:     w.domrec.check,
	}); err != nil {
		return err
	}

	w.log.Info("Plugin started")
	return nil
}

func (w *whois) Stop() {
	w.log.Info("Plugin stopped")
}
