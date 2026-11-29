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
// footprint website it names and the other platforms' profiles it links.
func (u *usernames) store(e *et.Event, s seed, h hit) {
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

	if !attributed {
		s.owner = nil // the profiles it links are not attributed either
	}
	n := u.linked(ctx, e, s, acct, h)
	if n > 0 {
		e.Session.Log().Info("linked platform accounts", "platform", h.platform.Platform, "handle", h.handle,
			"accounts", n, slog.Group("plugin", "name", u.name, "handler", u.name+"-Handler"))
	}
}

// linked stores the profiles on other platforms a verified profile links,
// and returns how many.
func (u *usernames) linked(ctx context.Context, e *et.Event, s seed, from *dbt.Entity, h hit) int {
	n := 0
	has := map[string]bool{}
	for _, l := range links(h.body) {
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
// to its owner: the confidence the configuration sets for the plugin's
// transformation from the seed's type (FQDN->Keybase, Identifier->Keybase,
// Account->Keybase), or for its ->ALL. Without one, it is defaultBar, or
// transformations.default's confidence when that is higher, so the defaults
// can raise the bar (the strict policy's 101 attributes nothing) but never
// lower it. Above 100, nothing is attributed.
func (u *usernames) bar(e *et.Event, s seed) int {
	cfg := e.Session.Config()
	if c := cfg.SetConfidence(string(s.from.Asset.AssetType()), u.name); c > 0 {
		return c
	}
	if d := cfg.DefaultTransformations; d != nil && d.Confidence > defaultBar {
		return d.Confidence
	}
	return defaultBar
}

// defaultBar is the attribution bar when the configuration sets none.
const defaultBar = 80

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
