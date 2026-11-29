// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
)

// fakeJudge answers every lead the same way, and keeps the questions.
type fakeJudge struct {
	mu     sync.Mutex
	answer et.AccountRelevanceAnswer
	asked  []*et.AccountRelevanceQuestion
}

func (f *fakeJudge) Name() string { return "model test" }

func (f *fakeJudge) Decide(_ context.Context, q *et.AccountRelevanceQuestion) (et.AccountRelevanceAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, q)
	return f.answer, nil
}

func (f *fakeJudge) questions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// waitProperty waits for the background lane to give ent the property.
func waitProperty(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, name string) string {
	t.Helper()
	for range 200 {
		if v := property(sess, ent, name); v != "" {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	return ""
}

func mastodon(t *testing.T, ps platforms) *usernames {
	t.Helper()
	for _, u := range ps {
		if u.platform.Platform == "Mastodon" {
			return u
		}
	}
	t.Fatal("no Mastodon plugin")
	return nil
}

// A lead that has a word in common with the scope is judged; a relevant
// answer at the bar, for an organization's handle, verifies it and links it
// to the organization.
func TestRelevantLeadIsLinked(t *testing.T) {
	ps, sess := newTestPlugin(t)
	judge := &fakeJudge{answer: et.AccountRelevanceAnswer{Relevance: et.AccountRelevant, Confidence: 90,
		Reason: "the profile names the organization's city", Cites: []int{2}}}
	sess.SetAccountRelevance(judge)
	u := mastodon(t, ps)

	owner := sess.Asset(t, &oamorg.Organization{ID: "utica-products", Name: "Utica Products"})
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	s := seed{handle: "example", kind: semantics.SeedOrganization, from: apex, owner: owner}
	h := hit{platform: u.platform, handle: "example", kind: semantics.PlatformProfileKind,
		body: `{"display_name":"Utica Products Midwest","note":"Widgets since 1990"}`}
	u.store(event(sess, apex), support.Footprint{"example.com"}, s, h)

	acct := findAccount(t, sess, "mastodon.social:example")
	if acct == nil {
		t.Fatal("the lead was not stored")
	}
	if got := waitProperty(t, sess, acct, "relevance"); got != et.AccountRelevant {
		t.Fatalf("relevance = %q", got)
	}
	if judge.questions() != 1 || !strings.Contains(strings.Join(judge.asked[0].Evidence, "\n"), "Utica Products") {
		t.Fatalf("questions = %+v", judge.asked)
	}
	if accts := targets(sess, owner, "account"); len(accts) != 1 || accts[0].ID != acct.ID {
		t.Errorf("the organization's accounts = %v", accts)
	}
	if property(sess, acct, "relevance_cites") == "" {
		t.Error("the cited evidence was not kept")
	}
	if f := judge.asked[0].Features; f["shared:name"] != 1 || f["seed:organization"] != 1 {
		t.Errorf("the lead's features = %v", f)
	}
	if property(sess, acct, "relevance_features") == "" {
		t.Error("the lead's features were not kept for review")
	}
}

// A lead with nothing in common with the scope is not asked about, and a
// person's lead is only advised on, however sure the answer.
func TestLeadsNotLinked(t *testing.T) {
	ps, sess := newTestPlugin(t)
	judge := &fakeJudge{answer: et.AccountRelevanceAnswer{Relevance: et.AccountRelevant, Confidence: 95,
		Reason: "the name matches", Cites: []int{1}}}
	sess.SetAccountRelevance(judge)
	u := mastodon(t, ps)

	owner := sess.Asset(t, &oamorg.Organization{ID: "utica-products", Name: "Utica Products"})
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	u.store(event(sess, apex), support.Footprint{"example.com"},
		seed{handle: "example", kind: semantics.SeedOrganization, from: apex, owner: owner},
		hit{platform: u.platform, handle: "example", kind: semantics.PlatformProfileKind,
			body: `{"display_name":"Hobby account","note":"Photos of trains"}`})
	stranger := findAccount(t, sess, "mastodon.social:example")
	if stranger == nil || property(sess, stranger, "relevance_by") != "rule: nothing in common with the scope" {
		t.Errorf("the unrelated lead = %v", stranger)
	}

	email := sess.Asset(t, support.EmailIdentifier("jsmith@example.com"))
	person := sess.Asset(t, &people.Person{ID: "Jane Smith", FullName: "Jane Smith"})
	u.store(event(sess, email), support.Footprint{"example.com"},
		seed{handle: "jsmith", kind: semantics.SeedPerson, from: email, owner: person},
		hit{platform: u.platform, handle: "jsmith", kind: semantics.PlatformProfileKind,
			body: `{"display_name":"Jane Smith","note":"Engineer"}`})
	lead := findAccount(t, sess, "mastodon.social:jsmith")
	if lead == nil || waitProperty(t, sess, lead, "relevance") != et.AccountRelevant {
		t.Fatalf("the person's lead = %v", lead)
	}
	if accts := targets(sess, person, "account"); len(accts) != 0 {
		t.Errorf("a person's lead was linked: %v", accts)
	}
	if judge.questions() != 1 {
		t.Errorf("%d questions, want 1", judge.questions())
	}
}
