// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"log/slog"
	"slices"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/voices"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// domainEvidence is the evidence a candidate domain carries to the scope:
// each of its signals at its catalog strength, with who asserts it, so
// that the scope weighs it by the admission rule the lens applied. A strong
// signal that rests on what assistants contributed is supporting, and a
// signal the catalog does not know is supporting and names nobody.
func domainEvidence(d lens.HorizontalDomain) []et.AdmissionEvidence {
	ev := make([]et.AdmissionEvidence, 0, len(d.SignalIDs))
	for _, id := range d.SignalIDs {
		e := et.AdmissionEvidence{Signal: id, Strength: et.StrengthSupporting}
		if s, ok := lens.LookupHorizontalSignal(id); ok {
			e.AssertedBy = s.AssertedBy
			switch {
			case s.Strength == lens.StrengthNegative:
				e.Strength = et.StrengthNegative
			case s.Strength == lens.StrengthStrong && !slices.Contains(d.Lowered(), id):
				e.Strength = et.StrengthStrong
			}
		}
		ev = append(ev, e)
	}
	return ev
}

// admitAssociated sends the submission's associations with the scope
// (through a registrant, a certificate subject or a location) to the scope
// as evidence, and logs an admission. A name is held to the admission rule
// for domains, so each of its associations says who is speaking: a
// certificate a public authority issued is an authority's word and admits,
// a registration is the name's own and does not by itself. The scored
// expansion weighs that with everything else known about the domain. Any
// other asset (an organization, an address) is admitted on its strongest
// association through a record that speaks for the scope, as a rule, and
// on no other: a record outside the scope that names something in it is
// its writer's word (speaks.go).
func (h *horizPlugin) admitAssociated(e *et.Event) {
	assocs, err := e.Session.Scope().IsAssociated(&et.Association{Submission: e.Entity})
	if err != nil || len(assocs) == 0 {
		return
	}

	evidence := func(a *et.Association, by string) et.AdmissionEvidence {
		return et.AdmissionEvidence{Signal: et.SignalAssociation, Strength: et.StrengthStrong,
			Cites: append([]*dbt.Entity{a.BestMatch}, a.Evidence...), Detail: a.Rationale, AssertedBy: by}
	}
	_, name := e.Entity.Asset.(*oamdns.FQDN)
	var best *et.Association
	var ev []et.AdmissionEvidence
	for _, a := range assocs {
		if name {
			ev = append(ev, evidence(a, h.associationVoice(e.Session, a)))
		} else if !h.recordSpeaks(e.Session, a.Through) {
			continue
		}
		if best == nil || a.Confidence > best.Confidence {
			best = a
		}
	}
	if best == nil {
		return
	}
	if !name {
		ev = []et.AdmissionEvidence{evidence(best, "")}
	}

	d, err := h.admit(e.Session, e.Entity, best.Confidence, ev...)
	if err == nil && d.Outcome == et.Admitted && d.DecidedBy != "matching" {
		e.Session.Log().Info(best.Rationale+"; admitted into scope", slog.Group("plugin", "name", h.name))
	}
}

// associationVoice is who is speaking in an association: an authority when
// a certificate a public authority issued ties the submission to the
// scope, since its issuer checked the subject, and otherwise the
// submission itself, in its registration or in a certificate it made.
func (h *horizPlugin) associationVoice(sess et.Session, a *et.Association) string {
	if a.Through != nil {
		if _, ok := a.Through.Asset.(*oamcert.TLSCertificate); ok &&
			!support.IssuerUnverified(sess.Ctx(), sess, a.Through) {
			return voices.Authority
		}
	}
	return voices.Candidate
}
