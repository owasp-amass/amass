// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// LinkContactOrg creates (or reuses) the organization a contact names, linked
// from its ContactRecord (organization), and dispatches it. It returns the
// organization, or nil. A contact's organization is stored after the rest of
// the contact, so the organization's own handlers find the contact complete.
func LinkContactOrg(e *et.Event, cr *dbt.Entity, name string, src *et.Source) *dbt.Entity {
	name = strings.TrimSpace(name)
	if cr == nil || name == "" {
		return nil
	}

	orgent, err := CreateOrgAsset(e.Session, cr, &oamgen.SimpleRelation{Name: "organization"},
		&oamorg.Organization{Name: name}, src)
	if err != nil || orgent == nil {
		return nil
	}

	DispatchOrg(e, orgent)
	return orgent
}

// DispatchOrg sends an organization on as an event.
func DispatchOrg(e *et.Event, orgent *dbt.Entity) {
	o, ok := orgent.Asset.(*oamorg.Organization)
	if !ok {
		return
	}
	_ = e.Dispatcher.DispatchEvent(&et.Event{
		Name:    fmt.Sprintf("%s:%s", o.Name, o.ID),
		Entity:  orgent,
		Session: e.Session,
	})
}

// OrgAtAddress stores an organization a register or a map lists at a street
// address: a ContactRecord for the listing, found at discoveredAt, tied to
// the address (ContactRecord --street_address--> StreetAddress) and to the
// organization (ContactRecord --organization--> Organization). The
// organization goes through CreateOrgAsset, so one already in the graph is
// reused. It returns the organization, or nil; the caller stores what else
// the listing says, then dispatches it (DispatchOrg).
func OrgAtAddress(e *et.Event, addr *dbt.Entity, o *oamorg.Organization, discoveredAt string,
	src *et.Source) *dbt.Entity {
	if addr == nil || o == nil || strings.TrimSpace(o.Name) == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	cr, err := support.CreateAsset(ctx, e.Session, &contact.ContactRecord{DiscoveredAt: discoveredAt}, src)
	if err != nil || cr == nil {
		return nil
	}
	if _, err := support.Relate(ctx, e.Session, cr,
		&oamgen.SimpleRelation{Name: "street_address"}, addr, src); err != nil {
		return nil
	}

	orgent, err := CreateOrgAsset(e.Session, cr, &oamgen.SimpleRelation{Name: "organization"}, o, src)
	if err != nil {
		return nil
	}
	return orgent
}
