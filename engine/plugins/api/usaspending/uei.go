// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usaspending

import (
	"errors"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// check searches the awards made under a Unique Entity ID an organization
// holds and stores each as received by that organization, with the
// recipient's parent. The ID is the match, not the recipient's name: a campus
// can hold its own UEI under a university system's legal name (a research
// foundation or a board of regents), which no search by the campus's name
// finds. Another source that lists the organization by its own name, such as
// a grant database, stores the UEI and dispatches it.
func (h *ueiAwards) check(e *et.Event) error {
	id, ok := e.Entity.Asset.(*oamgen.Identifier)
	if !ok {
		return errors.New("failed to extract the Identifier asset")
	}
	uei := normUEI(id.ID)
	if id.Type != org.UEIIdentifier || uei == "" {
		return nil
	}

	orgs := org.IdentifierHolders(e.Session, e.Entity)
	if len(orgs) == 0 {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Identifier), string(oam.FundsTransfer), h.plugin.name)
	if err != nil {
		return err
	}
	src := h.plugin.ueiSource()
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		return nil
	}

	a := h.plugin.awards
	rows := a.fetch(e, uei, func(r *award) bool { return normUEI(r.RecipientUEI) == uei })
	support.MarkAssetMonitored(e.Session, e.Entity, src)

	for _, orgent := range orgs {
		fundents, _, recipients := a.storeRows(e, orgent, rows)
		if len(fundents) > 0 {
			org.DispatchTransfers(e, fundents...)
		}
		if rid := recipients[uei]; rid != "" {
			a.storeParent(e, orgent, uei, rid)
		}
	}
	return nil
}
