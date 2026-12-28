// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package codehost reads an organization's public code-host organizations,
// from each in-scope registered domain, one plugin per code host
// (GitHub-Organizations, GitLab-Groups): the GitHub and GitLab accounts its
// stored website and social-media profile URLs name, and the GitHub
// organization named for the domain when that organization's profile names
// a website or email in the footprint (semantics code_hosts.json). Each is
// stored as a code_host_organization Account with its profile, its public
// repositories, the websites they name and its public members.
package codehost

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamurl "github.com/owasp-amass/open-asset-model/url"
	"golang.org/x/time/rate"
)

// maxBody bounds a code host's answer.
const maxBody = 4 << 20

type codeHosts struct {
	name    string
	host    string // the platform this plugin reads: GitHub or GitLab
	log     *slog.Logger
	source  *et.Source
	rlimit  *rate.Limiter // pacing of every request
	budget  func() bool   // whether a GitHub request may be made now
	catalog semantics.CodeHosts

	mu   sync.Mutex
	seen map[string]bool // session|host:handle already read
}

// NewGitHubOrganizations reads an organization's GitHub organizations.
func NewGitHubOrganizations() et.Plugin { return newCodeHost("GitHub-Organizations", "GitHub") }

// NewGitLabGroups reads an organization's GitLab groups.
func NewGitLabGroups() et.Plugin { return newCodeHost("GitLab-Groups", "GitLab") }

func newCodeHost(name, host string) *codeHosts {
	return &codeHosts{
		name:    name,
		host:    host,
		source:  &et.Source{Name: name, Confidence: 90},
		rlimit:  rate.NewLimiter(rate.Every(time.Second), 1),
		budget:  support.GitHubRequestAllowed,
		catalog: semantics.CodeHostCatalog(),
		seen:    make(map[string]bool),
	}
}

func (c *codeHosts) Name() string { return c.name }

func (c *codeHosts) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       c,
		Name:         c.name + "-Handler",
		Position:     42,
		MaxInstances: support.MinHandlerInstances,
		Transforms: []string{string(oam.Account), string(oam.URL), string(oam.ContactRecord),
			string(oam.Organization)},
		EventType: oam.FQDN,
		Callback:  c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *codeHosts) Stop() { c.log.Info("Plugin stopped") }

// candidate is a code-host account to read: named by the organization's
// stored URLs, or guessed from the domain.
type candidate struct {
	platform string // GitHub or GitLab
	handle   string
	named    bool
}

func (c *codeHosts) check(e *et.Event) error {
	apex, err := support.InScopeApexToCheck(e, oam.Account, c.source, c.name)
	if err != nil || apex == "" {
		return err
	}

	owner := org.OrgForControlledDomain(e.Session, apex)
	f := support.FootprintOf(e, apex)
	for _, cand := range candidates(e, owner, apex) {
		if cand.platform != c.host || !c.first(e, cand) {
			continue
		}
		switch cand.platform {
		case "GitHub":
			c.github(e, owner, apex, f, cand)
		case "GitLab":
			if cand.named {
				c.gitlab(e, owner, apex, cand)
			}
		}
	}
	return nil
}

// first reports whether the session has not read the candidate yet, and
// marks it read.
func (c *codeHosts) first(e *et.Event, cand candidate) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := e.Session.ID().String() + "|" + cand.platform + ":" + strings.ToLower(cand.handle)
	if c.seen[key] {
		return false
	}
	c.seen[key] = true
	return true
}

// candidates are the code-host accounts the owner's stored website and
// social-media profile URLs name, then the GitHub organization named for the
// domain's first label.
func candidates(e *et.Event, owner *dbt.Entity, apex string) []candidate {
	var out []candidate
	has := map[string]bool{}
	add := func(cand candidate) {
		if key := cand.platform + ":" + strings.ToLower(cand.handle); !has[key] {
			has[key] = true
			out = append(out, cand)
		}
	}

	if owner != nil {
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 20*time.Second)
		defer cancel()
		edges, _ := e.Session.DB().OutgoingEdges(ctx, owner, time.Time{}, "website", "social_media_profile")
		for _, ent := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, false) {
			if u, ok := ent.Asset.(*oamurl.URL); ok {
				if p, handle, ok := semantics.AccountHandle(u.Raw); ok && (p.Platform == "GitHub" ||
					p.Platform == "GitLab") {
					add(candidate{platform: p.Platform, handle: handle, named: true})
				}
			}
		}
	}
	if label, _, ok := strings.Cut(apex, "."); ok && label != "" {
		add(candidate{platform: "GitHub", handle: label})
	}
	return out
}

// profile is what a code-host organization's profile says about it.
type profile struct {
	host, handle, page string
	name, website      string
	email              string
	verified           bool
}

// scopeTie is what ties a code-host organization to the scope, and how
// strongly (support.ProfileTie's confidences). A tie somebody other than
// the organization account's writer vouches for is proved
// (support.ProvedTie); any other makes the account a lead.
type scopeTie struct {
	by         string
	confidence int
}

// namedTie is what ties an organization the owner's stored website or
// social-media profile URLs name: as strong as a footprint URL, and like it
// no proof, since a public source may have stored the URL.
const namedTie = "named by the organization's stored profile links"

// verifiedDomainTie is what ties an organization whose profile carries the
// platform's verified-domain badge and names a footprint domain. GitHub
// shows the badge only when the website and email on the profile match
// domains the organization proved it controls through a DNS record
// (https://docs.github.com/en/organizations/managing-organization-settings/verifying-or-approving-a-domain-for-your-organization).
const verifiedDomainTie = "the platform verified the domain "

// profileTie ties a code-host organization's profile to the scope. Proved,
// strongest first: the platform verified the footprint domain the profile
// names, or a page in scope links to the profile. Otherwise what its answer
// says of itself (a footprint website, email or host name, an in-scope
// phone number or organization's exact name), or, for one the owner's
// stored URLs name, at least that.
func profileTie(e *et.Event, f support.Footprint, cand candidate, p profile, body string) scopeTie {
	if d := tiedDomain(f, p); p.verified && d != "" {
		return scopeTie{by: verifiedDomainTie + d, confidence: support.TieVerifiedDomain}
	}
	if support.ProfileLinkedFromScope(e, p.page) {
		return scopeTie{by: support.LinkedByScope, confidence: support.TieLinkedByScope}
	}

	var t scopeTie
	if body != "" {
		t.by, _, t.confidence = support.ProfileTie(e.Session.Scope(), f, body)
	}
	if cand.named && t.confidence < support.TieURL {
		t = scopeTie{by: namedTie, confidence: support.TieURL}
	}
	return t
}

// lead records a code-host organization that only its own profile, or a
// stored link of unknown origin, ties to the scope: the Account with its
// profile page, the domain its handle came from and what tied it. Whoever
// holds the handle writes the profile, so the account is not the
// organization's until a person links it or a second party vouches for it:
// its repositories, members and websites are not read.
func (c *codeHosts) lead(e *et.Event, apex *dbt.Entity, p profile, t scopeTie) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	sess := e.Session

	acct, err := support.CreateAsset(ctx, sess, &account.Account{ID: p.host + ":" + p.handle,
		Type: account.CodeHostOrganization, Username: p.handle}, c.source)
	if err != nil || acct == nil {
		return
	}
	support.AddProperty(ctx, sess, acct, "verified", "false", c.source)
	support.AddProperty(ctx, sess, acct, "tied_by", t.by, c.source)
	support.AddProperty(ctx, sess, acct, "tied_confidence", strconv.Itoa(t.confidence), c.source)
	support.Link(ctx, sess, acct, "shares_username", apex, c.source)
	if pu := support.RawURLToOAM(p.page); pu != nil {
		if pent, err := support.CreateAsset(ctx, sess, pu, c.source); err == nil && pent != nil {
			support.Link(ctx, sess, acct, "profile_page", pent, c.source)
		}
	}
	sess.Log().Info("code-host organization left a lead", "account", p.host+":"+p.handle, "tied_by", t.by,
		slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
}

// store records a code-host organization with a proved tie as an Account:
// its profile as a
// ContactRecord, the domain it is tied to, what tied it, the organization
// that has it when the tie meets the attribution bar
// (support.AttributionBar, from FQDN-><plugin>), its repositories and the
// websites they name (dispatched), and its members.
func (c *codeHosts) store(e *et.Event, owner *dbt.Entity, domain string, p profile, t scopeTie,
	repos []repository, members []string) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	sess := e.Session

	acct, err := support.CreateAsset(ctx, sess, &account.Account{ID: p.host + ":" + p.handle,
		Type: account.CodeHostOrganization, Username: p.handle}, c.source)
	if err != nil || acct == nil {
		return
	}
	if p.verified {
		support.AddProperty(ctx, sess, acct, "verified_domain", "true", c.source)
	}
	support.AddProperty(ctx, sess, acct, "verified", "true", c.source)
	support.AddProperty(ctx, sess, acct, "verified_by", t.by, c.source)
	support.AddProperty(ctx, sess, acct, "verified_confidence", strconv.Itoa(t.confidence), c.source)
	attributed := owner != nil && t.confidence >= support.AttributionBar(sess.Config(), string(oam.FQDN), c.name)
	if attributed {
		support.Link(ctx, sess, owner, "account", acct, c.source)
	}
	if dom, err := support.CreateAsset(ctx, sess, &oamdns.FQDN{Name: domain}, c.source); err == nil && dom != nil {
		support.Link(ctx, sess, acct, "namespace_domain", dom, c.source)
	}

	if cr := support.LinkContactRecord(ctx, sess, acct, "contact", p.page, c.source); cr != nil {
		if p.website != "" {
			_ = support.LinkContactValue(ctx, sess, cr, p.website, c.source)
		}
		if p.email != "" {
			_ = support.LinkEmail(ctx, sess, cr, "id", p.email, c.source)
		}
		if p.name != "" {
			_ = org.LinkContactOrg(e, cr, p.name, c.source)
		}
	}

	c.link(ctx, e, acct, "website", p.website, true)
	for _, r := range repos {
		c.link(ctx, e, acct, "repository", r.page, false)
		c.link(ctx, e, acct, "website", r.homepage, true)
	}
	for _, m := range members {
		ent, err := support.CreateAsset(ctx, sess, &account.Account{ID: p.host + ":" + m, Type: account.CodeHostUser,
			Username: m}, c.source)
		if err != nil || ent == nil {
			continue
		}
		support.Link(ctx, sess, acct, "member", ent, c.source)
	}
	sess.Log().Info("code-host organization found", "account", p.host+":"+p.handle, "domain", domain,
		"verified_by", t.by, "attributed", attributed, "repositories", len(repos), "members", len(members), slog.Group("plugin", "name", c.name,
			"handler", c.name+"-Handler"))
}

// link stores raw as a URL the account names under label, and dispatches it
// when asked, so scope decides what is collected from it.
func (c *codeHosts) link(ctx context.Context, e *et.Event, acct *dbt.Entity, label, raw string, dispatch bool) {
	u := webURL(raw)
	if u == nil {
		return
	}
	ent, err := support.CreateAsset(ctx, e.Session, u, c.source)
	if err != nil || ent == nil {
		return
	}
	support.Link(ctx, e.Session, acct, label, ent, c.source)
	if dispatch {
		_ = e.Dispatcher.DispatchEvent(&et.Event{Name: u.Raw, Entity: ent, Session: e.Session})
	}
}

// webURL is the URL asset of a website a profile names, which often lacks
// its scheme ("owasp.org"), or nil.
func webURL(raw string) *oamurl.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return nil
	}
	return support.RawURLToOAM(raw)
}

// tiedDomain returns the footprint domain a profile's website or email is
// in, or "".
func tiedDomain(f support.Footprint, p profile) string {
	if u := webURL(p.website); u != nil {
		if d := f.Host(u.Raw); d != "" {
			return d
		}
	}
	return f.Address(p.email)
}
