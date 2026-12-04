// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"errors"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
)

// errPrivacyContact: the contact record names a privacy or proxy service.
var errPrivacyContact = errors.New("the contact record names a privacy service")

// isPrivacyProxyOrg reports whether an Organization entity is a WHOIS privacy /
// registrar proxy or a redaction placeholder. Such an organization is shared by
// many unrelated registrants, so it must never anchor horizontal scope
// expansion nor be added to scope itself.
func (h *horizPlugin) isPrivacyProxyOrg(ent *dbt.Entity) bool {
	if ent == nil {
		return false
	}
	o, ok := ent.Asset.(*oamorg.Organization)
	if !ok {
		return false
	}
	return registrant.IsPrivacyProxyName(o.Name)
}

// privacyPerson reports whether a contact record names a privacy or proxy
// service as its person: a registration card with the service's name and
// no organization. Every person the record ever named is read, whatever its
// age, since this only ever keeps a contact from being used.
func (h *horizPlugin) privacyPerson(sess et.Session, cr *dbt.Entity) bool {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, cr, time.Time{}, "person")
	if err != nil {
		return false
	}
	for _, to := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		if p, ok := to.Asset.(*people.Person); ok && registrant.IsPrivacyProxyName(p.FullName) {
			return true
		}
	}
	return false
}
