// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"fmt"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// OrgIdentifiers returns the Identifiers of idType the organization holds
// (Organization --id--> Identifier), from any source.
func OrgIdentifiers(sess et.Session, orgent *dbt.Entity, idType string) []*dbt.Entity {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	var out []*dbt.Entity
	if edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "id"); err == nil {
		for _, edge := range edges {
			if ent, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil && ent != nil {
				if id, ok := ent.Asset.(*oamgen.Identifier); ok && id.Type == idType {
					out = append(out, ent)
				}
			}
		}
	}
	return out
}

// IdentifierHolders returns the organizations that hold the Identifier
// (Organization --id--> Identifier), from any source.
func IdentifierHolders(sess et.Session, ident *dbt.Entity) []*dbt.Entity {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	var out []*dbt.Entity
	if edges, err := sess.DB().IncomingEdges(ctx, ident, time.Time{}, "id"); err == nil {
		for _, edge := range edges {
			if ent, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID); err == nil && ent != nil {
				if _, ok := ent.Asset.(*oamorg.Organization); ok {
					out = append(out, ent)
				}
			}
		}
	}
	return out
}

// DispatchIdentifier sends an Identifier on as an event, so the handlers that
// pivot on it (such as the award search by Unique Entity ID) see it.
func DispatchIdentifier(e *et.Event, ident *dbt.Entity) {
	id, ok := ident.Asset.(*oamgen.Identifier)
	if !ok {
		return
	}
	_ = e.Dispatcher.DispatchEvent(&et.Event{
		Name:    fmt.Sprintf("%s:%s", id.Type, id.ID),
		Entity:  ident,
		Session: e.Session,
	})
}
