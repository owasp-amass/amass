// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/people"
	"golang.org/x/time/rate"
)

// platforms are every platform's plugin, as the engine runs them.
type platforms []*usernames

func (ps platforms) each(e *et.Event, cb func(*usernames, *et.Event) error) error {
	for _, u := range ps {
		if err := cb(u, e); err != nil {
			return err
		}
	}
	return nil
}

func (ps platforms) domain(e *et.Event) error {
	return ps.each(e, (*usernames).domain)
}

func (ps platforms) email(e *et.Event) error {
	return ps.each(e, (*usernames).email)
}

func (ps platforms) directory(e *et.Event) error {
	return ps.each(e, (*usernames).directory)
}

func newTestPlugin(t *testing.T) (platforms, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	// The footprint policy's attribution bar (policy-footprint.yaml).
	for _, tr := range sess.Config().Transformations {
		tr.Confidence = 80
	}
	sess.Scope().AddDomain("example.com")

	var ps platforms
	for _, newPlugin := range Plugins() {
		u := newPlugin().(*usernames)
		u.rlimit = rate.NewLimiter(rate.Inf, 1)
		u.budget = func() bool { return true }
		u.log = slog.New(slog.NewTextHandler(io.Discard, nil))
		ps = append(ps, u)
	}
	return ps, sess
}

func event(sess *plugintest.Session, ent *dbt.Entity) *et.Event {
	return &et.Event{Entity: ent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
}

func findAccount(t *testing.T, sess *plugintest.Session, id string) *dbt.Entity {
	t.Helper()

	ents, err := sess.DB().FindEntitiesByContent(context.Background(), oam.Account, time.Time{}, 1,
		dbt.ContentFilters{"unique_id": id})
	if err != nil || len(ents) != 1 {
		return nil
	}
	return ents[0]
}

func targets(sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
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

// siteLinks stores a page of the organization's own site that links to the
// profile, as the crawlers store a page's links.
func siteLinks(t *testing.T, sess *plugintest.Session, profile string) {
	t.Helper()

	link := func(name string) *general.SimpleRelation { return &general.SimpleRelation{Name: name} }
	page := sess.Asset(t, support.RawURLToOAM("https://www.example.com/"))
	file := sess.Asset(t, &oamfile.File{URL: "https://www.example.com/", Name: "index.html", Type: "text/html"})
	sess.Edge(t, page, link("file"), file)
	sess.Edge(t, file, link("contains"), sess.Asset(t, support.RawURLToOAM(profile)))
}

func property(sess *plugintest.Session, ent *dbt.Entity, name string) string {
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, name)
	if err != nil || len(tags) == 0 {
		return ""
	}
	return tags[0].Property.Value()
}

// The domain's first label is asked on the platforms that take
// organizations' handles: a profile the organization's own site links to
// is verified, one that only names the footprint in its own text is a
// lead that keeps what it names, one naming nothing is a lead, and the
// domain itself is asked where the platform proves domain handles. GitHub,
// read by the code-host collector, is not asked.
func TestDomainHandles(t *testing.T) {
	u, sess := newTestPlugin(t)
	web := sess.Web()
	siteLinks(t, sess, "https://keybase.io/example")
	web.Reply("GET codeberg.org/api/v1/users/example", http.StatusOK,
		`{"login":"example","website":"https://www.example.com"}`)
	web.Reply("GET keybase.io/_/api/1.0/user/lookup.json", http.StatusOK,
		`{"them":[{"basics":{"username":"example"},"profile":{"bio":"See https:\/\/www.example.com\/about"}}]}`)
	web.Reply("GET mastodon.social/api/v1/accounts/lookup", http.StatusOK, `{"id":"109","note":"Hobby account"}`)
	web.Handle("GET public.api.bsky.app/xrpc/app.bsky.actor.getProfile", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("actor") == "example.com" {
			_, _ = io.WriteString(w, `{"did":"did:plc:abc","handle":"example.com"}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	if err := u.domain(event(sess, apex)); err != nil {
		t.Fatal(err)
	}

	kb := findAccount(t, sess, "keybase:example")
	if kb == nil || property(sess, kb, "verified") != "true" ||
		property(sess, kb, "verified_by") != support.LinkedByScope {
		t.Fatalf("keybase account = %v; requests %v", kb, web.Requests())
	}
	// what a profile says of itself is whoever holds the handle's word
	cb := findAccount(t, sess, "codeberg:example")
	if cb == nil || property(sess, cb, "verified") != "false" || property(sess, cb, "tied_by") != "example.com" ||
		property(sess, cb, "verified_by") != "" || len(targets(sess, cb, "website")) != 0 {
		t.Errorf("codeberg lead = %v, verified %q, tied by %q", cb, property(sess, cb, "verified"),
			property(sess, cb, "tied_by"))
	}
	if pages := targets(sess, kb, "profile_page"); len(pages) != 1 {
		t.Errorf("keybase profile page = %v", pages)
	}
	if seeds := targets(sess, kb, "shares_username"); len(seeds) != 1 || seeds[0].ID != apex.ID {
		t.Errorf("keybase seed = %v", seeds)
	}
	if sites := targets(sess, kb, "website"); len(sites) != 1 {
		t.Errorf("keybase website = %v", sites)
	}
	if s := property(sess, kb, "profile_summary"); !strings.Contains(s, "https://www.example.com/about") {
		t.Errorf("keybase profile summary = %q", s)
	}

	if m := findAccount(t, sess, "mastodon.social:example"); m == nil || property(sess, m, "verified") != "false" {
		t.Errorf("mastodon lead = %v", m)
	}
	if b := findAccount(t, sess, "bluesky:example.com"); b == nil || property(sess, b, "verified") != "true" {
		t.Errorf("bluesky domain handle = %v", b)
	}
	if findAccount(t, sess, "bluesky:example.bsky.social") != nil {
		t.Error("a missing bluesky handle was stored")
	}
	for _, r := range web.Requests() {
		if strings.Contains(r, "api.github.com") || strings.Contains(r, "gitlab.com") {
			t.Errorf("asked a code host about an organization's handle: %s", r)
		}
	}
}

// An in-scope address's local part is asked about; a verified profile is
// linked to the person who has the address, and the profiles it links are
// stored too.
func TestEmailHandle(t *testing.T) {
	u, sess := newTestPlugin(t)
	web := sess.Web()
	siteLinks(t, sess, "https://github.com/jsmith")
	web.Reply("GET api.github.com/users/jsmith", http.StatusOK,
		`{"login":"jsmith","type":"User","blog":"https://jsmith.example.com","twitter_username":"jsmith"}`)
	web.Reply("GET dev.to/api/users/by_username", http.StatusOK,
		`{"username":"jsmith","summary":"Writing at https://x.com/jsmithwrites and https://github.com/jsmith"}`)

	email := sess.Asset(t, support.EmailIdentifier("jsmith@example.com"))
	person := sess.Asset(t, &people.Person{ID: "Jane Smith", FullName: "Jane Smith"})
	sess.Edge(t, person, &general.SimpleRelation{Name: "id"}, email)

	if err := u.email(event(sess, email)); err != nil {
		t.Fatal(err)
	}

	gh := findAccount(t, sess, "github:jsmith")
	if gh == nil || property(sess, gh, "verified") != "true" {
		t.Fatalf("github account = %v; requests %v", gh, web.Requests())
	}
	if a := gh.Asset.(*account.Account); a.Type != account.CodeHostUser {
		t.Errorf("github account type = %q", a.Type)
	}
	if accts := targets(sess, person, "account"); len(accts) != 1 || accts[0].ID != gh.ID {
		t.Errorf("person's accounts = %v", accts)
	}

	dev := findAccount(t, sess, "dev:jsmith")
	if dev == nil || property(sess, dev, "verified") != "false" {
		t.Fatalf("dev lead = %v", dev)
	}
	if findAccount(t, sess, "x:jsmithwrites") != nil {
		t.Error("an unverified profile's links were stored")
	}
}

// A verified profile's links to other platforms' profiles are stored as the
// subject's accounts, seeded by the verified profile, and its links to other
// sites as its websites.
func TestLinkedProfiles(t *testing.T) {
	u, sess := newTestPlugin(t)
	web := sess.Web()
	siteLinks(t, sess, "https://codeberg.org/jsmith")
	web.Reply("GET codeberg.org/api/v1/users/jsmith", http.StatusOK,
		`{"login":"jsmith","website":"https://example.com","description":"Also https://x.com/jsmithwrites `+
			`and https://blog.example.net/jsmith","featured":"https://codeberg.org/someoneelse"}`)

	email := sess.Asset(t, support.EmailIdentifier("jsmith@example.com"))
	person := sess.Asset(t, &people.Person{ID: "Jane Smith", FullName: "Jane Smith"})
	sess.Edge(t, person, &general.SimpleRelation{Name: "id"}, email)
	if err := u.email(event(sess, email)); err != nil {
		t.Fatal(err)
	}

	cb := findAccount(t, sess, "codeberg:jsmith")
	x := findAccount(t, sess, "x:jsmithwrites")
	if cb == nil || x == nil {
		t.Fatalf("accounts = %v, %v", cb, x)
	}
	if seeds := targets(sess, x, "shares_username"); len(seeds) != 1 || seeds[0].ID != cb.ID {
		t.Errorf("linked account's seed = %v", seeds)
	}
	if pages := targets(sess, x, "profile_page"); len(pages) != 1 {
		t.Errorf("linked account's profile page = %v", pages)
	}
	if findAccount(t, sess, "codeberg:someoneelse") != nil {
		t.Error("a link to the profile's own platform was stored as one of its accounts")
	}
	var blog bool
	for _, site := range targets(sess, cb, "website") {
		if strings.Contains(site.Asset.Key(), "blog.example.net") {
			blog = true
		}
		if strings.Contains(site.Asset.Key(), "x.com") {
			t.Errorf("another platform's profile was stored as a website: %s", site.Asset.Key())
		}
	}
	if !blog {
		t.Error("the profile's link to another site was not stored")
	}
}

// Generic, departmental and out-of-footprint addresses are not asked about:
// a mailbox no Person has, whose local part does not read as a name, is not
// a person's.
func TestSkippedHandles(t *testing.T) {
	u, sess := newTestPlugin(t)
	web := sess.Web()

	for _, addr := range []string{"info@example.com", "webmaster@example.com", "jsmith@example.org",
		"wellnesscenter@example.com", "a@example.com"} {
		email := sess.Asset(t, support.EmailIdentifier(addr))
		if err := u.email(event(sess, email)); err != nil {
			t.Fatal(err)
		}
	}
	if reqs := web.Requests(); len(reqs) != 0 {
		t.Errorf("requests = %v", reqs)
	}
}

// A directory account's username is asked about when its realm is in the
// footprint.
func TestDirectoryHandle(t *testing.T) {
	u, sess := newTestPlugin(t)
	web := sess.Web()
	web.Reply("GET hub.docker.com/v2/users/jsmith/", http.StatusOK, `{"username":"jsmith"}`)

	in := sess.Asset(t, &account.Account{ID: "directory:example.com:jsmith", Type: "directory", Username: "jsmith"})
	person := sess.Asset(t, &people.Person{ID: "Jane Smith", FullName: "Jane Smith"})
	sess.Edge(t, in, &general.SimpleRelation{Name: "user"}, person)
	out := sess.Asset(t, &account.Account{ID: "directory:example.org:adoe", Type: "directory", Username: "adoe"})
	// a workstation's login is not a person's handle
	machine := sess.Asset(t, &account.Account{ID: "directory:example.com:lab-pc-a524", Type: "directory",
		Username: "lab-pc-a524"})
	for _, ent := range []*dbt.Entity{in, out, machine} {
		if err := u.directory(event(sess, ent)); err != nil {
			t.Fatal(err)
		}
	}

	d := findAccount(t, sess, "dockerhub:jsmith")
	if d == nil {
		t.Fatalf("docker hub account missing; requests %v", web.Requests())
	}
	if seeds := targets(sess, d, "shares_username"); len(seeds) != 1 || seeds[0].ID != in.ID {
		t.Errorf("seed = %v", seeds)
	}
	for _, r := range web.Requests() {
		if strings.Contains(r, "adoe") {
			t.Errorf("asked about an out-of-footprint directory account: %s", r)
		}
		if strings.Contains(r, "lab-pc-a524") {
			t.Errorf("asked about a workstation's login: %s", r)
		}
	}
}

func TestSummary(t *testing.T) {
	platform := func(name string) semantics.AccountPlatform {
		for _, p := range semantics.CheckedPlatforms() {
			if p.Platform == name {
				return p
			}
		}
		t.Fatalf("no platform %s", name)
		return semantics.AccountPlatform{}
	}

	got := summary(platform("Mastodon"), `{"id":"109","display_name":"Example Project",`+
		`"note":"<p>Security &amp; privacy at <a href=\"https://www.example.com\">example.com</a></p>",`+
		`"url":"https://mastodon.social/@example"}`)
	for _, want := range []string{"name: Example Project", "bio: Security & privacy at example.com",
		"links: https://www.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("mastodon summary %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "mastodon.social") {
		t.Errorf("mastodon summary keeps the platform's own link: %q", got)
	}

	got = summary(platform("Linktree"), `<script src="https://cdn.example.net/app.js"></script>`+
		`<a href="https://schema.org/ProfilePage">x</a><a href="https://www.example.com/news">news</a>`)
	if got != "links: https://www.example.com/news" {
		t.Errorf("linktree summary = %q", got)
	}

	got = summary(platform("Telegram"), `<meta property="og:title" content="Example Project">`+
		`<meta property="og:description" content="News from example.com">`)
	if got != "name: Example Project; bio: News from example.com" {
		t.Errorf("telegram summary = %q", got)
	}

	long := summary(platform("DEV"), `{"summary":"`+strings.Repeat("word ", 400)+`"}`)
	if n := len([]rune(long)); n > semantics.MaxProfileSummary()+1 {
		t.Errorf("summary is %d characters", n)
	}
}

func TestReadsAsName(t *testing.T) {
	for local, want := range map[string]bool{"jane.smith": true, "j_smith": true, "mary-ann.jones": true,
		"jsmith": false, "wellnesscenter": false, "career_services": false, "j.s": false, "jane.smith2": false,
		"cs-dept": false, "radio-engineering": false, "mirrors-nospam": false, "example_events": false} {
		if got := readsAsName(local, "example"); got != want {
			t.Errorf("readsAsName(%q) = %v, want %v", local, got, want)
		}
	}
}

// A verified profile is linked to its owner only when its tie meets the
// policy's bar: above 100, nothing is attributed.
func TestAttributionBar(t *testing.T) {
	u, sess := newTestPlugin(t)
	sess.Config().Transformations["identifier->all"].Confidence = 101
	web := sess.Web()
	siteLinks(t, sess, "https://codeberg.org/jsmith")
	web.Reply("GET codeberg.org/api/v1/users/jsmith", http.StatusOK,
		`{"login":"jsmith","website":"https://example.com"}`)

	email := sess.Asset(t, support.EmailIdentifier("jsmith@example.com"))
	person := sess.Asset(t, &people.Person{ID: "Jane Smith", FullName: "Jane Smith"})
	sess.Edge(t, person, &general.SimpleRelation{Name: "id"}, email)
	if err := u.email(event(sess, email)); err != nil {
		t.Fatal(err)
	}

	cb := findAccount(t, sess, "codeberg:jsmith")
	if cb == nil || property(sess, cb, "verified") != "true" {
		t.Fatalf("codeberg account = %v", cb)
	}
	if accts := targets(sess, person, "account"); len(accts) != 0 {
		t.Errorf("attributed above the bar: %v", accts)
	}
}

// Each platform is its own plugin, named for its data source.
func TestPluginsPerPlatform(t *testing.T) {
	names := map[string]bool{}
	for _, newPlugin := range Plugins() {
		names[newPlugin().Name()] = true
	}
	for _, want := range []string{"Keybase", "Bluesky", "GitHub-Users", "Linktree"} {
		if !names[want] {
			t.Errorf("no %s plugin in %v", want, names)
		}
	}
	if len(names) != len(semantics.CheckedPlatforms()) {
		t.Errorf("plugins = %v", names)
	}
}

// The bar is what the configuration sets for the plugin's transformation or
// its ->ALL; a confidence only the defaults gave is not a bar below 80, and
// defaults above 80 raise it.
func TestAttributionBarDefaults(t *testing.T) {
	ps, sess := newTestPlugin(t)
	var cb *usernames
	for _, u := range ps {
		if u.name == "Codeberg-Users" {
			cb = u
		}
	}
	if cb == nil {
		t.Fatal("no Codeberg-Users plugin")
	}
	email := sess.Asset(t, support.EmailIdentifier("jsmith@example.com"))
	s := seed{handle: "jsmith", kind: semantics.SeedPerson, from: email}
	all := sess.Config().Transformations["identifier->all"]

	all.Confidence, all.InheritedConfidence = 50, true
	if got := cb.bar(event(sess, email), s); got != support.DefaultAttributionBar {
		t.Errorf("with the defaults' 50, the bar is %d, want %d", got, support.DefaultAttributionBar)
	}
	sess.Config().DefaultTransformations.Confidence = 101
	if got := cb.bar(event(sess, email), s); got != 101 {
		t.Errorf("with the strict defaults, the bar is %d, want 101", got)
	}
	sess.Config().Transformations["identifier->codeberg-users"] = &config.Transformation{From: "identifier",
		To: "codeberg-users", Confidence: 60}
	if got := cb.bar(event(sess, email), s); got != 60 {
		t.Errorf("with Identifier->Codeberg-Users at 60, the bar is %d", got)
	}
	all.Confidence, all.InheritedConfidence = 90, false
	delete(sess.Config().Transformations, "identifier->codeberg-users")
	if got := cb.bar(event(sess, email), s); got != 90 {
		t.Errorf("with Identifier->ALL at 90, the bar is %d", got)
	}
}
