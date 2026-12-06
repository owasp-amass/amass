// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"log/slog"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// websiteAnchor returns the domain in scope that the organization has for
// its official website (Organization --website--> URL, whose host is in
// scope), or "". A target whose registrant is hidden names no organization
// in its registration, so nothing in scope ties an organization to it; the
// organization a curated source records as owning the target's website
// (the Wikidata collector) is then the one whose related domains are
// weighed. The organization itself does not join the scope: each domain the
// expansion finds still needs its own evidence, measured against the
// domains in scope (lens.FindRelatedDomainsAnchored).
func (h *horizPlugin) websiteAnchor(sess et.Session, orgEnt *dbt.Entity) string {
	if orgEnt == nil || h.isPrivacyProxyOrg(orgEnt) {
		return ""
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, orgEnt, time.Time{}, "website")
	if err != nil || len(edges) == 0 {
		return ""
	}
	for _, ent := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		u, ok := ent.Asset.(*oamurl.URL)
		if !ok {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Host, "."))
		if host == "" {
			continue
		}
		if m, conf := sess.Scope().IsAssetInScope(&oamdns.FQDN{Name: host}, 0); conf > 0 && m != nil {
			return host
		}
	}
	return ""
}

// expandFromWebsite runs the scored domain expansion for an organization
// outside the scope whose official website is in scope, and reports
// whether it did. It logs the anchor once a session.
func (h *horizPlugin) expandFromWebsite(e *et.Event, orgEnt *dbt.Entity) bool {
	domain := h.websiteAnchor(e.Session, orgEnt)
	if domain == "" {
		return false
	}

	key := e.Session.ID().String() + "|" + orgEnt.ID
	h.mu.Lock()
	first := !h.anchored[key]
	h.anchored[key] = true
	h.mu.Unlock()
	if first {
		context.AfterFunc(e.Session.Ctx(), func() {
			h.mu.Lock()
			delete(h.anchored, key)
			h.mu.Unlock()
		})
		e.Session.Log().Info("organization anchored by its official website", "org", orgEnt.Asset.Key(),
			"website", domain, slog.Group("plugin", "name", h.name))
	}

	h.expandRelatedDomains(e, orgEnt)
	return true
}
