// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"errors"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

type horOrg struct {
	name   string
	plugin *horizPlugin
}

func (h *horOrg) Name() string {
	return h.name
}

func (h *horOrg) check(e *et.Event) error {
	_, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return errors.New("failed to cast the Organization asset")
	}

	// the expansion policy may admit nothing at all
	if !e.Session.Config().Widens() {
		return nil
	}

	// A privacy-proxy / registrar-proxy organization is the registrant of
	// record for thousands of unrelated domains; never expand scope from it
	// (principle 8, horizontal-domain-correlation-spec.md).
	if h.plugin.isPrivacyProxyOrg(e.Entity) {
		return nil
	}

	if h.plugin.isEntityInScope(e.Session, e.Entity) {
		h.processInScope(e)
		return nil
	}
	h.plugin.admitAssociated(e)
	// an organization still outside the scope whose official website is in
	// it is the anchor of a target whose registrant is hidden
	if !h.plugin.isEntityInScope(e.Session, e.Entity) {
		h.plugin.expandFromWebsite(e, e.Entity)
	}
	return nil
}

func (h *horOrg) processInScope(e *et.Event) {
	// Scored horizontal expansion for this in-scope organization: the registered
	// domains, netblocks and autonomous systems its signals tie to it are scored
	// and the strong ones added to scope, journaled and reconsiderable, in place
	// of the old single-signal enqueues.
	h.plugin.expandRelatedDomains(e, e.Entity)
	h.plugin.expandRelatedInfrastructure(e, e.Entity)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.ContactRecord), h.plugin.name)
	if err != nil {
		return
	}

	edges, err := e.Session.DB().IncomingEdges(ctx, e.Entity, since, "organization")
	if err != nil || len(edges) == 0 {
		return
	}

	for _, from := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, true) {
		// check this is a contact record
		if from.Asset.AssetType() != oam.ContactRecord {
			continue
		}
		// a record outside the scope that names the organization is its
		// writer's word, and admits nothing (speaks.go)
		if !h.plugin.contactSpeaks(e.Session, from) {
			continue
		}
		// Bring the contact record's other organizations and locations into
		// scope; their own events drive the scored expansion for each. The
		// netblocks and ASes are handled by expandRelatedInfrastructure above.
		if orgs, locs := h.plugin.lookupContactRecordOrgsAndStreetAddresses(e.Session, from); len(orgs) > 0 || len(locs) > 0 {
			for _, o := range orgs {
				h.plugin.admitIfOutOfScope(e.Session, o, et.SignalSharedContactRecord)
			}
			for _, loc := range locs {
				h.plugin.admitIfOutOfScope(e.Session, loc, et.SignalSharedContactRecord)
			}
		}
	}
}
