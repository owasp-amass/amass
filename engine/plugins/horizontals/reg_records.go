// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"fmt"

	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type horRegRec struct {
	name   string
	plugin *horizPlugin
}

func (h *horRegRec) Name() string {
	return h.name
}

func (h *horRegRec) check(e *et.Event) error {
	t := e.Entity.Asset.AssetType()

	// the expansion policy may admit nothing at all
	if !e.Session.Config().Widens() {
		return nil
	}

	switch t {
	case oam.AutnumRecord, oam.IPNetRecord:
	case oam.DomainRecord:
		// the registration of a candidate being examined has just been
		// stored: score what it says, whoever its registrant is
		h.plugin.scoreExamined(e)
	default:
		return fmt.Errorf("asset type not supported: %s", t)
	}

	cr, err := h.plugin.getContactRecord(e.Session, e.Entity, "registrant_contact")
	if err != nil {
		return nil
	}

	orgs, locs := h.plugin.lookupContactRecordOrgsAndStreetAddresses(e.Session, cr)
	if len(orgs) == 0 && len(locs) == 0 {
		return nil
	}

	// the scored expansion that weighs the registered asset for an
	// organization in scope: it finds the asset through the registrant
	// signal, so the scope change is scored, journaled and reconsiderable
	expand := h.plugin.expandRelatedInfrastructure
	if t == oam.DomainRecord {
		expand = h.plugin.expandRelatedDomains
	}
	h.process(e, orgs, locs, expand)
	return nil
}

// process handles a registration of any kind. One in scope admits the
// organization and the address it names. One outside the scope that names
// an organization or an address in scope is its writer's word (speaks.go):
// the asset it registers is weighed by expand for each such organization,
// and nothing else it names is admitted unless that admits the asset.
func (h *horRegRec) process(e *et.Event, orgs, locs []*dbt.Entity, expand func(*et.Event, *dbt.Entity)) {
	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		h.plugin.admitNamed(e.Session, orgs, locs)
		return
	}
	if !h.plugin.namesScope(e.Session, orgs, locs) {
		return
	}
	for _, o := range orgs {
		if h.plugin.isEntityInScope(e.Session, o) {
			expand(e, o)
		}
	}
	// the expansion admitted what the registration registers: it speaks now
	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		h.plugin.admitNamed(e.Session, orgs, locs)
	}
}
