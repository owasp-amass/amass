// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/account"
)

// maxLinked bounds the other platforms' profiles stored from one verified
// profile.
const maxLinked = 20

// store records a profile as an Account: its profile page, the asset its
// handle came from, whether it is verified and, when it is, the owner, the
// footprint website it names and the other platforms' profiles it links. A
// lead is handed to the session's judge (judge).
func (u *usernames) store(e *et.Event, f support.Footprint, s seed, h hit) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	verified := h.verifiedBy != ""
	src := u.lead
	if verified {
		src = u.source
	}
	id := h.platform.IDPrefix() + ":" + strings.ToLower(h.handle)
	acct := u.account(ctx, e, id, h.handle, h.kind, h.platform.Check.ProfileFor(h.handle), src)
	if acct == nil {
		return
	}
	support.Link(ctx, e.Session, acct, "username_seed", s.from, src)
	support.AddProperty(ctx, e.Session, acct, "verified", boolText(verified))
	support.AddProperty(ctx, e.Session, acct, "seed_kind", s.kind)
	support.AddProperty(ctx, e.Session, acct, "profile_summary", summary(h.platform, h.body))
	e.Session.Log().Info("platform account found", "platform", h.platform.Platform, "handle", h.handle,
		"seed", s.kind, "verified_by", h.verifiedBy, slog.Group("plugin", "name", u.name, "handler",
			u.name+"-Handler"))
	if !verified {
		u.judge(e, f, s, h, acct)
		return
	}
	support.AddProperty(ctx, e.Session, acct, "verified_by", h.verifiedBy)
	support.AddProperty(ctx, e.Session, acct, "verified_confidence", strconv.Itoa(h.confidence))
	attributed := s.owner != nil && h.confidence >= u.bar(e, s)
	if attributed {
		support.Link(ctx, e.Session, s.owner, "account", acct, u.source)
	}
	if site := support.RawURLToOAM(h.website); site != nil {
		if ent, err := e.Session.DB().CreateAsset(ctx, site); err == nil && ent != nil {
			support.AddSource(ctx, e.Session, ent, src)
			support.Link(ctx, e.Session, acct, "website", ent, src)
			_ = e.Dispatcher.DispatchEvent(&et.Event{Name: site.Raw, Entity: ent, Session: e.Session})
		}
	}
	u.siteLinks(ctx, e.Session, acct, h, src)

	if !attributed {
		s.owner = nil // the profiles it links are not attributed either
	}
	n := u.linked(ctx, e, s, acct, h)
	if n > 0 {
		e.Session.Log().Info("linked platform accounts", "platform", h.platform.Platform, "handle", h.handle,
			"accounts", n, slog.Group("plugin", "name", u.name, "handler", u.name+"-Handler"))
	}
}

// siteLinks stores the websites a verified profile links that are not the
// footprint site it names nor another platform's profile (linked stores
// those), as its website relations: the related-domains lens reads them for
// the organization's other domains. They are stored, not enumerated.
func (u *usernames) siteLinks(ctx context.Context, sess et.Session, acct *dbt.Entity, h hit, src *et.Source) {
	n := 0
	for _, l := range support.ProfileLinks(h.body) {
		if l == h.website || !offPlatformLink(h.platform, l) {
			continue
		}
		if _, _, ok := semantics.AccountHandle(l); ok {
			continue
		}
		site := support.RawURLToOAM(l)
		if site == nil {
			continue
		}
		ent, err := sess.DB().CreateAsset(ctx, site)
		if err != nil || ent == nil {
			continue
		}
		support.AddSource(ctx, sess, ent, src)
		support.Link(ctx, sess, acct, "website", ent, src)
		if n++; n == maxLinked {
			return
		}
	}
}

// linked stores the profiles on other platforms a verified profile links,
// and returns how many.
func (u *usernames) linked(ctx context.Context, e *et.Event, s seed, from *dbt.Entity, h hit) int {
	n := 0
	has := map[string]bool{}
	for _, l := range support.ProfileLinks(h.body) {
		// A platform's own links on a profile page are its navigation and
		// featured profiles, not the profile's links.
		p, handle, ok := semantics.AccountHandle(l)
		if !ok || p.Platform == h.platform.Platform {
			continue
		}
		key := p.Platform + ":" + strings.ToLower(handle)
		if has[key] {
			continue
		}
		has[key] = true

		acct := u.account(ctx, e, p.IDPrefix()+":"+strings.ToLower(handle), handle, linkedKind(p), l, u.source)
		if acct == nil {
			continue
		}
		support.Link(ctx, e.Session, acct, "username_seed", from, u.source)
		support.AddProperty(ctx, e.Session, acct, "verified", "true")
		support.AddProperty(ctx, e.Session, acct, "seed_kind", s.kind)
		support.AddProperty(ctx, e.Session, acct, "verified_by", h.platform.Platform+" profile "+h.handle)
		if s.owner != nil {
			support.Link(ctx, e.Session, s.owner, "account", acct, u.source)
		}
		if n++; n == maxLinked {
			break
		}
	}
	return n
}

// account creates a platform's Account for a handle, with its profile page.
func (u *usernames) account(ctx context.Context, e *et.Event, id, handle, kind, profile string,
	src *et.Source) *dbt.Entity {
	ent, err := e.Session.DB().CreateAsset(ctx, &account.Account{ID: id, Type: kind, Username: handle})
	if err != nil || ent == nil {
		return nil
	}
	support.AddSource(ctx, e.Session, ent, src)

	if pu := support.RawURLToOAM(profile); pu != nil {
		if pent, err := e.Session.DB().CreateAsset(ctx, pu); err == nil && pent != nil {
			support.AddSource(ctx, e.Session, pent, src)
			support.Link(ctx, e.Session, ent, "profile_page", pent, src)
		}
	}
	return ent
}

// linkedKind is the account type of a platform's account a profile links.
func linkedKind(p semantics.AccountPlatform) string {
	if p.Check != nil && p.Check.Kind != "" {
		return p.Check.Kind
	}
	return semantics.PlatformProfileKind
}

// bar is the confidence a profile's tie needs before the account is linked
// to its owner (support.AttributionBar), from the seed's type: FQDN->Keybase,
// Identifier->Keybase or Account->Keybase.
func (u *usernames) bar(e *et.Event, s seed) int {
	return support.AttributionBar(e.Session.Config(), string(s.from.Asset.AssetType()), u.name)
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
