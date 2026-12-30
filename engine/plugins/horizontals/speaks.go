// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// Whose word a contact record is. A registration is written by whoever
// registered the asset, and names any organization and any address its
// writer chose. The registration of an asset in scope is the scope's word
// about itself, so the organization and the address it names are admitted.
// A registration outside the scope that names an organization or an address
// in scope is a stranger's word about the scope: the domain or network it
// registers is weighed by the scored expansion, with the registration as
// the candidate's voice, and nothing else it names is admitted until the
// asset it registers is. Without that, one registration in an
// organization's name at another party's address brought that party, and
// the networks registered to it, into scope.

// recordSpeaks reports whether the record with associative value speaks
// for the scope: a registration in scope, or a certificate a public
// authority issued for a name in scope.
func (h *horizPlugin) recordSpeaks(sess et.Session, rec *dbt.Entity) bool {
	if rec == nil || rec.Asset == nil {
		return false
	}

	switch v := rec.Asset.(type) {
	case *oamreg.DomainRecord, *oamreg.IPNetRecord, *oamreg.AutnumRecord:
		return h.isEntityInScope(sess, rec)
	case *oamcert.TLSCertificate:
		if v.SubjectCommonName == "" || support.IssuerUnverified(sess.Ctx(), sess, rec) {
			return false
		}
		_, conf := sess.Scope().IsAssetInScope(&oamdns.FQDN{Name: v.SubjectCommonName}, 0)
		return conf > 0
	}
	return false
}

// contactSpeaks reports whether a contact record speaks for the scope:
// one of the records it is the contact of does (recordSpeaks).
func (h *horizPlugin) contactSpeaks(sess et.Session, cr *dbt.Entity) bool {
	if cr == nil {
		return false
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()

	edges, err := sess.DB().IncomingEdges(ctx, cr, time.Time{})
	if err != nil {
		return false
	}
	for _, from := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, true) {
		if h.recordSpeaks(sess, from) {
			return true
		}
	}
	return false
}

// speaksFor returns which contact records speak for the scope about the
// organization (lens.FindRelatedInfrastructureVouched): those contactSpeaks
// accepts, read once each. An organization the run was given is the
// person's word that every record of the name is the target's, so every
// contact speaks for it (nil). For one the run admitted, a registration in
// its name counts only with something a namesake would not share.
func (h *horizPlugin) speaksFor(sess et.Session, orgEnt *dbt.Entity) func(string) bool {
	if sess.Scope().Standing(orgEnt.Asset) == et.InScope {
		return nil
	}

	known := map[string]bool{}
	return func(contactID string) bool {
		if v, ok := known[contactID]; ok {
			return v
		}
		ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
		defer cancel()

		cr, err := sess.DB().FindEntityById(ctx, contactID)
		known[contactID] = err == nil && h.contactSpeaks(sess, cr)
		return known[contactID]
	}
}

// namesScope reports whether one of the organizations or addresses a
// registration outside the scope names is in scope.
func (h *horizPlugin) namesScope(sess et.Session, orgs, locs []*dbt.Entity) bool {
	for _, group := range [][]*dbt.Entity{orgs, locs} {
		for _, ent := range group {
			if h.isEntityInScope(sess, ent) {
				return true
			}
		}
	}
	return false
}

// admitNamed admits the organizations and addresses a registration in
// scope names.
func (h *horizPlugin) admitNamed(sess et.Session, orgs, locs []*dbt.Entity) {
	for _, group := range [][]*dbt.Entity{orgs, locs} {
		for _, ent := range group {
			h.admitIfOutOfScope(sess, ent, et.SignalSharedContactRecord)
		}
	}
}
