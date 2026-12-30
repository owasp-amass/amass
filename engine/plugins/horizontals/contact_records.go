// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

func (h *horizPlugin) getContactRecord(sess et.Session, ent *dbt.Entity, label string) (*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(ent.Asset.AssetType()), string(oam.ContactRecord), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, ent, since, label)
	if err != nil || len(edges) == 0 {
		return nil, errors.New("failed to obtain the contact record")
	}

	to, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		return nil, err
	}

	if _, valid := to.Asset.(*oamcon.ContactRecord); valid {
		return to, nil
	}
	return nil, errors.New("failed to cast the ContactRecord entity")
}

func (h *horizPlugin) lookupContactRecordOrgsAndStreetAddresses(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, []*dbt.Entity) {
	var orgents []*dbt.Entity

	ents, err := h.getContactRecordOrganizations(sess, cr)
	if errors.Is(err, errPrivacyContact) || h.privacyPerson(sess, cr) {
		// nothing on the contact names the registrant: the address is the
		// service's, as the organization is
		return nil, nil
	}
	if err == nil {
		for _, ent := range ents {
			if _, valid := ent.Asset.(*oamorg.Organization); valid {
				orgents = append(orgents, ent)
			}
		}
	}

	set := stringset.New()
	defer set.Close()

	var locents []*dbt.Entity
	for _, o := range orgents {
		if ents, err := h.getOrganizationStreetAddresses(sess, o); err == nil && len(ents) > 0 {
			for _, ent := range ents {
				if set.Has(ent.ID) {
					continue
				}
				if _, valid := ent.Asset.(*oamcon.StreetAddress); valid {
					set.Insert(ent.ID)
					locents = append(locents, ent)
				}
			}
		}
	}

	if ents, err := h.getContactRecordStreetAddresses(sess, cr); err == nil && len(ents) > 0 {
		for _, ent := range ents {
			if set.Has(ent.ID) {
				continue
			}
			if _, valid := ent.Asset.(*oamcon.StreetAddress); valid {
				set.Insert(ent.ID)
				locents = append(locents, ent)
			}
		}
	}

	return orgents, locents
}

func (h *horizPlugin) getContactRecordOrganizations(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.ContactRecord), string(oam.Organization), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, cr, since, "organization")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero organizations found")
	}

	seconds := 5 * len(edges)
	octx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(octx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamorg.Organization); valid {
			// A WHOIS privacy / registrar proxy (e.g. "Domains By Proxy, LLC")
			// is the registrant of record for thousands of unrelated domains;
			// using it as a correlation anchor would pull every one of them into
			// scope. Nothing on its contact record anchors horizontal expansion
			// (principle 8, horizontal-domain-correlation-spec.md).
			if h.isPrivacyProxyOrg(to) {
				sess.Log().Debug("ignoring the contact record of a privacy-proxy registrant for horizontal correlation",
					slog.String("organization", to.Asset.Key()), slog.Group("plugin", "name", h.name))
				return nil, errPrivacyContact
			}
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the organization")
	}
	return results, nil
}

func (h *horizPlugin) getContactRecordStreetAddresses(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.ContactRecord), string(oam.StreetAddress), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, cr, since, "street_address")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero locations found")
	}

	seconds := 5 * len(edges)
	lctx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(lctx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamcon.StreetAddress); valid {
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the locations")
	}
	return results, nil
}

func (h *horizPlugin) getOrganizationStreetAddresses(sess et.Session, o *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.Organization), string(oam.StreetAddress), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, o, since, "hq_address", "street_address")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero locations found")
	}

	seconds := 5 * len(edges)
	lctx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(lctx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamcon.StreetAddress); valid {
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the locations")
	}
	return results, nil
}
