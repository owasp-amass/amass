// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"fmt"

	et "github.com/owasp-amass/amass/v5/engine/types"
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
	var rlabel string
	t := e.Entity.Asset.AssetType()

	// the expansion policy may admit nothing at all
	if !e.Session.Config().Widens() {
		return nil
	}

	switch t {
	case oam.AutnumRecord:
		rlabel = "registrant"
	case oam.DomainRecord:
		rlabel = "registrant_contact"
		// the registration of a candidate being examined has just been
		// stored: score what it says, whoever its registrant is
		h.plugin.scoreExamined(e)
	case oam.IPNetRecord:
		rlabel = "registrant"
	default:
		return fmt.Errorf("asset type not supported: %s", t)
	}

	cr, err := h.plugin.getContactRecord(e.Session, e.Entity, rlabel)
	if err != nil {
		return nil
	}

	orgs, locs := h.plugin.lookupContactRecordOrgsAndStreetAddresses(e.Session, cr)
	if len(orgs) == 0 && len(locs) == 0 {
		return nil
	}

	switch t {
	case oam.AutnumRecord:
		h.processAutnumRecord(e, orgs, locs)
	case oam.DomainRecord:
		h.processDomainRecord(e, orgs, locs)
	case oam.IPNetRecord:
		h.processIPNetRecord(e, orgs, locs)
	}
	return nil
}

func (h *horRegRec) processAutnumRecord(e *et.Event, orgs []*dbt.Entity, locs []*dbt.Entity) {
	// check if the autnum record / registered autonomous system is in scope
	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
		return
	}

	var found bool
	for _, o := range orgs {
		if h.plugin.isEntityInScope(e.Session, o) {
			found = true
			break
		}
	}

	if !found {
		for _, loc := range locs {
			if h.plugin.isEntityInScope(e.Session, loc) {
				found = true
				break
			}
		}
	}

	if found {
		// The organization's autonomous system and its netblocks are added
		// through the scored infrastructure expansion for each in-scope
		// organization, rather than a direct single-signal enqueue, so the scope
		// change is scored, journaled and reconsiderable.
		for _, o := range orgs {
			if h.plugin.isEntityInScope(e.Session, o) {
				h.plugin.expandRelatedInfrastructure(e, o)
			}
		}
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
	}
}

func (h *horRegRec) processDomainRecord(e *et.Event, orgs []*dbt.Entity, locs []*dbt.Entity) {
	// check if the domain record / registered domain name is in scope
	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
		return
	}

	var found bool
	for _, o := range orgs {
		if h.plugin.isEntityInScope(e.Session, o) {
			found = true
			break
		}
	}

	if !found {
		for _, loc := range locs {
			if h.plugin.isEntityInScope(e.Session, loc) {
				found = true
				break
			}
		}
	}

	if found {
		// The registered domain is added through the scored horizontal
		// expansion for each in-scope organization (which includes this
		// domain via the shared-registrant signal), rather than a direct
		// single-signal enqueue, so the scope change is scored and journaled.
		for _, o := range orgs {
			if h.plugin.isEntityInScope(e.Session, o) {
				h.plugin.expandRelatedDomains(e, o)
			}
		}
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
	}
}

func (h *horRegRec) processIPNetRecord(e *et.Event, orgs []*dbt.Entity, locs []*dbt.Entity) {
	// check if the ipnet record / registered netblock is in scope
	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
		return
	}

	var found bool
	for _, o := range orgs {
		if h.plugin.isEntityInScope(e.Session, o) {
			found = true
			break
		}
	}

	if !found {
		for _, loc := range locs {
			if h.plugin.isEntityInScope(e.Session, loc) {
				found = true
				break
			}
		}
	}

	if found {
		// The registered netblock is added through the scored infrastructure
		// expansion for each in-scope organization (which includes it via the
		// netblock-registrant signal), rather than a direct single-signal
		// enqueue, so the scope change is scored, journaled and reconsiderable.
		for _, o := range orgs {
			if h.plugin.isEntityInScope(e.Session, o) {
				h.plugin.expandRelatedInfrastructure(e, o)
			}
		}
		for _, o := range orgs {
			h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
		}
		for _, loc := range locs {
			h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
		}
	}
}
