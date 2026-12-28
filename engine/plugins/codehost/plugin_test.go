// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package codehost

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

func targets(t *testing.T, sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()

	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	if err != nil {
		return nil
	}
	var out []*dbt.Entity
	for _, edge := range edges {
		if a, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func newTestPlugin(t *testing.T) (*codeHosts, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	c := NewGitHubOrganizations().(*codeHosts)
	c.rlimit = rate.NewLimiter(rate.Inf, 1)
	c.budget = func() bool { return true }
	c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return c, sess
}

// A GitHub organization guessed from the domain is the organization's when
// GitHub verified the footprint domain its profile names, and is stored
// with its repositories and public members.
func TestGuessedOrganizationInTheFootprint(t *testing.T) {
	c, sess := newTestPlugin(t)
	sess.Scope().AddDomain("example.com")
	web := sess.Web()
	web.Reply("GET api.github.com/orgs/example", http.StatusOK, `{"login":"example","type":"Organization",`+
		`"name":"Example Project","blog":"www.example.com","email":"info@example.com","is_verified":true}`)
	web.Reply("GET api.github.com/orgs/example/repos", http.StatusOK, `[
		{"html_url":"https://github.com/example/site","homepage":"https://docs.example.com","fork":false},
		{"html_url":"https://github.com/example/fork","homepage":"","fork":true}]`)
	web.Reply("GET api.github.com/orgs/example/public_members", http.StatusOK, `[{"login":"dev1"},{"login":"dev2"}]`)

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	accts, err := sess.DB().FindEntitiesByContent(context.Background(), oam.Account, time.Time{}, 1,
		dbt.ContentFilters{"unique_id": "github:example"})
	if err != nil || len(accts) != 1 {
		t.Fatalf("the organization account = %v, %v; requests %v", accts, err, web.Requests())
	}
	acct := accts[0]
	if a := acct.Asset.(*account.Account); a.Type != account.CodeHostOrganization {
		t.Errorf("account = %+v", a)
	}
	if got := targets(t, sess, acct, "repository"); len(got) != 1 {
		t.Errorf("repositories = %v", got)
	}
	if got := targets(t, sess, acct, "website"); len(got) != 2 {
		t.Errorf("websites = %v", got)
	}
	if got := targets(t, sess, acct, "member"); len(got) != 2 {
		t.Errorf("members = %v", got)
	}
	doms := targets(t, sess, acct, "namespace_domain")
	if len(doms) != 1 || doms[0].Asset.(*oamdns.FQDN).Name != "example.com" {
		t.Errorf("namespace domain = %v", doms)
	}
	if crs := targets(t, sess, acct, "contact"); len(crs) != 1 || len(targets(t, sess, crs[0], "organization")) != 1 {
		t.Errorf("the profile's contact record = %v", crs)
	}
	if got := tag(sess, acct, "verified_by"); got != verifiedDomainTie+"example.com" || tag(sess, acct, "verified") != "true" {
		t.Errorf("verified by %q", got)
	}
}

func tag(sess *plugintest.Session, ent *dbt.Entity, name string) string {
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, name)
	if err != nil || len(tags) == 0 {
		return ""
	}
	return tags[0].Property.Value()
}

// An organization account that only names the footprint in its own profile
// is whoever holds the handle's word: it is left a lead, with what tied it,
// and its repositories, members and websites are not read. A page in scope
// that links to the profile makes it the organization's.
func TestAProfilesOwnWordLeavesALead(t *testing.T) {
	const org = `{"login":"example","type":"Organization","name":"Example Project","blog":"www.example.com",` +
		`"email":"info@example.com"}`
	for _, linked := range []bool{false, true} {
		c, sess := newTestPlugin(t)
		sess.Scope().AddDomain("example.com")
		web := sess.Web()
		web.Reply("GET api.github.com/orgs/example", http.StatusOK, org)
		web.Reply("GET api.github.com/orgs/example/repos", http.StatusOK,
			`[{"html_url":"https://github.com/example/site","homepage":"https://docs.example.net","fork":false}]`)
		web.Reply("GET api.github.com/orgs/example/public_members", http.StatusOK, `[{"login":"dev1"}]`)
		if linked {
			link := func(name string) *general.SimpleRelation { return &general.SimpleRelation{Name: name} }
			page := sess.Asset(t, support.RawURLToOAM("https://www.example.com/"))
			file := sess.Asset(t, &oamfile.File{URL: "https://www.example.com/", Name: "index.html", Type: "text/html"})
			sess.Edge(t, page, link("file"), file)
			sess.Edge(t, file, link("contains"), sess.Asset(t, support.RawURLToOAM("https://github.com/example")))
		}

		apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
		if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
		accts, err := sess.DB().FindEntitiesByContent(context.Background(), oam.Account, time.Time{}, 1,
			dbt.ContentFilters{"unique_id": "github:example"})
		if err != nil || len(accts) != 1 {
			t.Fatalf("linked %t: the organization account = %v, %v", linked, accts, err)
		}
		acct := accts[0]
		repos, sites, doms := targets(t, sess, acct, "repository"), targets(t, sess, acct, "website"),
			targets(t, sess, acct, "namespace_domain")
		if linked {
			if tag(sess, acct, "verified") != "true" || tag(sess, acct, "verified_by") != support.LinkedByScope ||
				len(repos) != 1 || len(doms) != 1 {
				t.Errorf("a profile the site links to: verified %q by %q, repositories %v, domain %v",
					tag(sess, acct, "verified"), tag(sess, acct, "verified_by"), repos, doms)
			}
			continue
		}
		if tag(sess, acct, "verified") != "false" || tag(sess, acct, "tied_by") != "info@example.com" ||
			tag(sess, acct, "verified_by") != "" {
			t.Errorf("the lead: verified %q, tied by %q, verified by %q", tag(sess, acct, "verified"),
				tag(sess, acct, "tied_by"), tag(sess, acct, "verified_by"))
		}
		if len(repos)+len(sites)+len(doms)+len(targets(t, sess, acct, "member"))+len(targets(t, sess, acct, "contact")) != 0 {
			t.Errorf("a lead's repositories %v, websites %v or domain %v were stored", repos, sites, doms)
		}
		if seeds := targets(t, sess, acct, "shares_username"); len(seeds) != 1 || seeds[0].ID != apex.ID {
			t.Errorf("the lead's seed = %v", seeds)
		}
		if reqs := web.Requests(); len(reqs) != 1 {
			t.Errorf("a lead was read past its profile: %v", reqs)
		}
	}
}

// A guessed organization whose profile names nothing in the footprint is
// someone else's, and nothing is stored or read past its profile.
func TestGuessedOrganizationElsewhere(t *testing.T) {
	c, sess := newTestPlugin(t)
	sess.Scope().AddDomain("example.com")
	web := sess.Web()
	web.Reply("GET api.github.com/orgs/example", http.StatusOK, `{"login":"example","type":"Organization",`+
		`"blog":"https://example.net","email":""}`)

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	accts, _ := sess.DB().FindEntitiesByType(context.Background(), oam.Account, time.Time{}, 10)
	if len(accts) != 0 {
		t.Errorf("accounts = %v", accts)
	}
	if reqs := web.Requests(); len(reqs) != 1 {
		t.Errorf("requests = %v", reqs)
	}
}

// A guessed organization whose profile gives an in-scope organization's
// exact name ties to the scope as the username plugins' profiles do, as a
// lead that records what tied it.
func TestGuessedOrganizationByName(t *testing.T) {
	c, sess := newTestPlugin(t)
	sess.Scope().AddDomain("example.com")
	sess.Scope().Add(&oamorg.Organization{Name: "Utica Products"})
	web := sess.Web()
	web.Reply("GET api.github.com/orgs/example", http.StatusOK, `{"login":"example","type":"Organization",`+
		`"name":"Utica Products","blog":"https://example.net"}`)

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	accts, err := sess.DB().FindEntitiesByContent(context.Background(), oam.Account, time.Time{}, 1,
		dbt.ContentFilters{"unique_id": "github:example"})
	if err != nil || len(accts) != 1 {
		t.Fatalf("the organization account = %v, %v", accts, err)
	}
	if got := tag(sess, accts[0], "tied_confidence"); got != strconv.Itoa(support.TieOrgName) ||
		tag(sess, accts[0], "verified") != "false" {
		t.Errorf("tied_confidence = %q, verified %q", got, tag(sess, accts[0], "verified"))
	}
}

func TestParseGitLab(t *testing.T) {
	p, id, ok := parseGitLabGroup([]byte(`{"id":42,"name":"Example","full_path":"example",` +
		`"web_url":"https://gitlab.com/groups/example"}`))
	if !ok || id != 42 || p.handle != "example" || p.page != "https://gitlab.com/groups/example" {
		t.Fatalf("parseGitLabGroup = %+v, %d, %v", p, id, ok)
	}
	repos := parseGitLabProjects([]byte(`[{"web_url":"https://gitlab.com/example/a","forked_from_project":null},
		{"web_url":"https://gitlab.com/example/b","forked_from_project":{"id":1}}]`), 10)
	if len(repos) != 1 || repos[0].page != "https://gitlab.com/example/a" {
		t.Errorf("parseGitLabProjects = %v", repos)
	}
}

func TestWebURL(t *testing.T) {
	for raw, want := range map[string]string{"www.example.com": "https://www.example.com",
		"http://example.com/x": "http://example.com/x", "": "", "ftp://example.com": ""} {
		got := ""
		if u := webURL(raw); u != nil {
			got = u.Raw
		}
		if got != want {
			t.Errorf("webURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Each code host is its own plugin: the GitLab plugin never asks GitHub
// about the domain's label.
func TestEachCodeHostItsOwnPlugin(t *testing.T) {
	_, sess := newTestPlugin(t)
	sess.Scope().AddDomain("example.com")
	web := sess.Web()

	c := NewGitLabGroups().(*codeHosts)
	c.rlimit = rate.NewLimiter(rate.Inf, 1)
	c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	if c.Name() != "GitLab-Groups" || NewGitHubOrganizations().Name() != "GitHub-Organizations" {
		t.Errorf("plugin names = %s, %s", c.Name(), NewGitHubOrganizations().Name())
	}

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if reqs := web.Requests(); len(reqs) != 0 {
		t.Errorf("requests = %v", reqs)
	}
}
