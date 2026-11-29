// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/documents"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	"github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// seed is a handle to ask the platforms about, and where it came from.
type seed struct {
	handle string
	kind   string      // semantics.SeedOrganization or SeedPerson
	from   *dbt.Entity // the apex FQDN, email Identifier or directory Account
	owner  *dbt.Entity // the organization or person a verified profile is linked to, or nil
	// domain marks the registered domain itself, asked only on platforms
	// that prove domain handles.
	domain bool
}

// domain asks about the organization's handles when an in-scope registered
// domain is checked.
func (u *usernames) domain(e *et.Event) error {
	apex, err := support.InScopeApexToCheck(e, oam.Account, u.source, u.name)
	if err != nil || apex == "" {
		return err
	}

	owner := org.OrgForControlledDomain(e.Session, apex)
	seeds := []seed{{handle: apex, kind: semantics.SeedOrganization, from: e.Entity, owner: owner, domain: true}}
	for _, h := range orgHandles(e, owner, apex) {
		seeds = append(seeds, seed{handle: h, kind: semantics.SeedOrganization, from: e.Entity, owner: owner})
	}
	u.run(e, support.FootprintOf(e, apex), seeds)
	return nil
}

// orgHandles are the handles the organization's stored website and
// social-media profile URLs name, then the domain's first label.
func orgHandles(e *et.Event, owner *dbt.Entity, apex string) []string {
	var out []string
	has := map[string]bool{}
	add := func(h string) {
		if h = strings.ToLower(h); h != "" && !has[h] {
			has[h] = true
			out = append(out, h)
		}
	}

	if owner != nil {
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 20*time.Second)
		defer cancel()
		edges, _ := e.Session.DB().OutgoingEdges(ctx, owner, time.Time{}, "website", "social_media_profile")
		for _, edge := range edges {
			ent, err := e.Session.DB().FindEntityById(ctx, edge.ToEntity.ID)
			if err != nil {
				continue
			}
			if url, ok := ent.Asset.(*oamurl.URL); ok {
				if _, h, ok := semantics.AccountHandle(url.Raw); ok {
					add(h)
				}
			}
		}
	}
	if label, _, ok := strings.Cut(apex, "."); ok {
		add(label)
	}
	return out
}

// email asks about the local part of an email address in the footprint.
func (u *usernames) email(e *et.Event) error {
	id, ok := e.Entity.Asset.(*general.Identifier)
	if !ok || id.Type != general.EmailAddress {
		return nil
	}
	local, domain, ok := strings.Cut(strings.ToLower(id.ID), "@")
	f := support.SessionFootprint(e)
	if !ok || local == "" || f.DomainOf(domain) == "" || !u.firstAsk(e, oam.Identifier) {
		return nil
	}

	// A mailbox is a person's only on evidence: a Person who has it, or a
	// local part that reads as a name (jane.smith, j_smith). Offices and
	// departments (admissions, wellnesscenter) have mailboxes too, and their
	// handles find only strangers.
	owner := linkedPerson(e, e.Entity, true, "id")
	if owner == nil && !readsAsName(local, orgLabel(f.DomainOf(domain))) {
		return nil
	}
	u.runPerson(e, f, seed{handle: local, kind: semantics.SeedPerson, from: e.Entity, owner: owner})
	return nil
}

// directory asks about the username of a directory account whose realm is
// in the footprint, when it is a person's.
func (u *usernames) directory(e *et.Event) error {
	a, ok := e.Entity.Asset.(*account.Account)
	if !ok || a.Type != documents.DirectoryAccount || a.Username == "" {
		return nil
	}
	parts := strings.SplitN(a.ID, ":", 3)
	f := support.SessionFootprint(e)
	if len(parts) != 3 || f.DomainOf(parts[1]) == "" || !u.firstAsk(e, oam.Account) {
		return nil
	}

	// A directory username is a person's only on the same evidence as a
	// mailbox: a Person the account names as its user, or a username that
	// reads as a name. Documents also name workstations and shared logins
	// (dkw-pblic-a524), whose handles find only strangers.
	owner := linkedPerson(e, e.Entity, false, "user")
	if owner == nil && !readsAsName(strings.ToLower(a.Username), orgLabel(f.DomainOf(parts[1]))) {
		return nil
	}
	u.runPerson(e, f, seed{handle: a.Username, kind: semantics.SeedPerson, from: e.Entity, owner: owner})
	return nil
}

// firstAsk reports whether the event's asset has not been asked about
// within its TTL, and marks it asked.
func (u *usernames) firstAsk(e *et.Event, from oam.AssetType) bool {
	since, err := support.TTLStartTime(e.Session.Config(), string(from), string(oam.Account), u.name)
	if err != nil || support.AssetMonitoredWithinTTL(e.Session, e.Entity, u.source, since) {
		return false
	}
	support.MarkAssetMonitored(e.Session, e.Entity, u.source)
	return true
}

// personSeeds are the people's handles asked about in each session, shared
// by every platform's plugin so the bound is the session's, not each
// plugin's.
var personSeeds = struct {
	sync.Mutex
	asked map[string]map[string]bool // session -> seed asset IDs
}{asked: map[string]map[string]bool{}}

// runPerson asks about a person's handle while the session has people's
// handles left (semantics.MaxPersonSeeds). A seed another platform's plugin
// already took is asked here too.
func (u *usernames) runPerson(e *et.Event, f support.Footprint, s seed) {
	personSeeds.Lock()
	key := e.Session.ID().String()
	asked := personSeeds.asked[key]
	if asked == nil {
		asked = map[string]bool{}
		personSeeds.asked[key] = asked
	}
	if !asked[s.from.ID] && len(asked) >= semantics.MaxPersonSeeds() {
		personSeeds.Unlock()
		return
	}
	asked[s.from.ID] = true
	personSeeds.Unlock()

	u.run(e, f, []seed{s})
}

// linkedPerson is the Person an asset is linked to under label: one that
// links to it when incoming, or one it links to.
func linkedPerson(e *et.Event, ent *dbt.Entity, incoming bool, label string) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	db := e.Session.DB()
	read := db.OutgoingEdges
	if incoming {
		read = db.IncomingEdges
	}
	edges, err := read(ctx, ent, time.Time{}, label)
	if err != nil {
		return nil
	}
	for _, edge := range edges {
		other := edge.ToEntity
		if incoming {
			other = edge.FromEntity
		}
		if p, err := db.FindEntityById(ctx, other.ID); err == nil && p.Asset.AssetType() == oam.Person {
			return p
		}
	}
	return nil
}

// readsAsName reports whether an email local part reads as a person's name:
// two or more parts of letters split by dots, underscores or hyphens, the
// last a family name of two letters or more, no part a generic handle and
// no part the organization's own name, org (jane.smith, j_smith,
// mary-ann.jones, but not career.services, cs-dept or acme_events at acme).
func readsAsName(local, org string) bool {
	parts := strings.FieldsFunc(local, func(r rune) bool { return r == '.' || r == '_' || r == '-' })
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if semantics.GenericHandle(p) || (org != "" && p == org) {
			return false
		}
		for _, r := range p {
			if r < 'a' || r > 'z' {
				return false
			}
		}
	}
	return len(parts[len(parts)-1]) >= 2
}

// orgLabel is a registered domain's first label, the organization's own
// name as its handles write it (acme for acme.edu), or "".
func orgLabel(domain string) string {
	label, _, _ := strings.Cut(strings.ToLower(domain), ".")
	return label
}
