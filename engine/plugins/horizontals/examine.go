// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// examine has the scope examine a candidate left for review
// (et.StandingExamined): the handlers that ask only a registry or a resolver
// look up its registration and resolve its name, and nothing connects to it.
// The organization it is examined for is remembered, so that the candidate
// is scored again as soon as its registration is stored (scoreExamined). The
// scope marks a domain once, so a candidate found again by a later pass is
// not queued again.
func (h *horizPlugin) examine(sess et.Session, orgEnt *dbt.Entity, org, domain string) {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	ent, _ := h.candidateEntity(ctx, sess, domain)
	if ent == nil {
		return
	}
	h.examinedFor(sess, domain, orgEnt)
	if sess.Scope().Examine(ent) {
		sess.Log().Info("horizontal correlation examines a candidate", "domain", domain, "org", org,
			slog.Group("plugin", "name", h.name))
	}
}

// examinedKey names a candidate of a session in the plugin's examined map.
func examinedKey(sess et.Session, domain string) string {
	return sess.ID().String() + "|" + strings.ToLower(strings.TrimSpace(domain))
}

// examinedFor remembers the organization a session's candidate is examined
// for, until the session ends.
func (h *horizPlugin) examinedFor(sess et.Session, domain string, orgEnt *dbt.Entity) {
	if orgEnt == nil {
		return
	}
	key := examinedKey(sess, domain)

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.examined[key]; ok {
		return
	}
	h.examined[key] = orgEnt
	context.AfterFunc(sess.Ctx(), func() {
		h.mu.Lock()
		delete(h.examined, key)
		h.mu.Unlock()
	})
}

// scoreExamined scores the organization a candidate is examined for when
// the candidate's registration record comes by: the registry and the
// registrar have just answered, and what they said (the registrant, the
// name servers) is stored. Without this the record was scored only when its
// registrant was an organization in scope, or by the next timed run.
func (h *horizPlugin) scoreExamined(e *et.Event) {
	if dr, ok := e.Entity.Asset.(*oamreg.DomainRecord); ok {
		h.scoreCandidate(e.Session, dr.Domain)
	}
}

// scoreCandidate scores the organization a session's candidate domain is
// examined for, because something new about the candidate was stored: its
// registration (scoreExamined), or what the examination of its zone learned
// (support.OnCandidateEvidence), such as a name server of the
// organization's answering for it. A domain that is not being examined
// scores nothing. The pass is paced like any other (evaluate): at once when
// the gap since the last run has passed, and otherwise when it has.
func (h *horizPlugin) scoreCandidate(sess et.Session, domain string) {
	if sess == nil || sess.Done() {
		return
	}

	h.mu.Lock()
	orgEnt := h.examined[examinedKey(sess, domain)]
	h.mu.Unlock()
	if orgEnt != nil {
		h.expandRelatedDomains(&et.Event{Session: sess, Entity: orgEnt}, orgEnt)
	}
}

// unexamine ends the examination of a candidate that a person, the
// horizontal classifier or the model rejected: the lookups stop for it and
// for the names under it. A candidate a person later takes back for review
// is examined again.
func (h *horizPlugin) unexamine(sess et.Session, org, domain string) {
	if sess.Scope().Unexamine(domain) {
		sess.Log().Info("horizontal correlation stopped examining a candidate", "domain", domain, "org", org,
			slog.Group("plugin", "name", h.name))
	}
}

// candidateEntity returns the stored FQDN of a candidate domain, or says why
// there is none. A candidate can be a domain only names under it are stored
// for, as when a certificate of the organization is for a host of a domain
// not seen before; its own name is stored then, since the scope admits and
// examines stored assets.
func (h *horizPlugin) candidateEntity(ctx context.Context, sess et.Session, domain string) (*dbt.Entity, string) {
	if ent := h.domainEntity(ctx, sess, domain); ent != nil {
		return ent, ""
	}

	name := strings.ToLower(strings.TrimSpace(domain))
	if name == "" {
		return nil, "the candidate has no name"
	}
	fq, err := support.CreateAsset(ctx, sess, &oamdns.FQDN{Name: name}, h.source)
	if err != nil || fq == nil {
		return nil, "the domain name could not be stored"
	}
	return fq, ""
}
