// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oampeop "github.com/owasp-amass/open-asset-model/people"
)

// Judging leads: a profile that shares a handle taken from the footprint,
// with nothing in it that ties it to the scope by rule, is asked of the
// session's judge (et.AccountRelevanceDecider) when it has a word in common
// with the scope's anchors; one with nothing in common is left a lead by
// rule. A relevant answer at the attribution bar, for an organization's
// handle, under attribution auto, verifies the profile and links it to the
// organization. Every other answer, and every answer about a person's
// handle, is kept on the account as advice.

// relevanceBudget bounds the judging of one lead.
const relevanceBudget = 3 * time.Minute

// relevanceEvidenceMax bounds the facts a question gives.
const relevanceEvidenceMax = 24

// relevanceDecisions judges the leads one at a time, beside the pipeline.
var relevanceDecisions = support.NewBackgroundLane("account relevance", relevanceBudget)

// relevanceAsked counts the leads judged in each session, shared by every
// platform's plugin (semantics.MaxRelevanceQuestions).
var relevanceAsked = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// judge asks the session's judge about the lead h, stored as acct, when it
// has something in common with the scope and the session has questions
// left.
func (u *usernames) judge(e *et.Event, f support.Footprint, s seed, h hit, acct *dbt.Entity) {
	d := e.Session.AccountRelevance()
	if d == nil || acct == nil {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	q, anchors := u.relevanceQuestion(ctx, e, f, s, h)
	cancel()
	shared := inCommon(anchors, h)
	if len(shared) == 0 {
		support.AddProperty(e.Session.Ctx(), e.Session, acct, "relevance", et.AccountUnrelated)
		support.AddProperty(e.Session.Ctx(), e.Session, acct, "relevance_by", "rule: nothing in common with the scope")
		return
	}
	if !takeRelevanceQuestion(e.Session.ID().String()) {
		return
	}
	q.Features = leadFeatures(h, s, shared)
	if raw, err := json.Marshal(q.Features); err == nil {
		support.AddProperty(e.Session.Ctx(), e.Session, acct, "relevance_features", string(raw))
	}

	relevanceDecisions.Enqueue(e.Session, "ar|"+acct.ID, u.name, h.handle, func(ctx context.Context) {
		a, err := d.Decide(ctx, q)
		if err != nil {
			e.Session.Log().Info("username lead left a lead: "+err.Error(), "platform", h.platform.Platform,
				"handle", h.handle, slog.Group("plugin", "name", u.name))
			return
		}
		by := a.DecidedBy
		if by == "" {
			by = d.Name()
		}
		u.answer(ctx, e, s, h, acct, q, a, by)
	})
}

// leadFeatures describes the lead for the account-relevance classifier
// (ai.AccountRelevanceFeatures).
func leadFeatures(h hit, s seed, shared []string) map[string]float64 {
	var parts []string
	for part, vals := range support.ProfileParts(h.body) {
		if len(vals) > 0 {
			parts = append(parts, part)
		}
	}
	links := 0
	for _, l := range support.ProfileLinks(h.body) {
		if offPlatformLink(h.platform, l) {
			links++
		}
	}
	return ai.AccountRelevanceFeatures(h.platform.Platform, s.kind, parts, links, shared)
}

// takeRelevanceQuestion reports whether the session has a question left,
// and takes it.
func takeRelevanceQuestion(session string) bool {
	relevanceAsked.Lock()
	defer relevanceAsked.Unlock()
	if relevanceAsked.n[session] >= semantics.MaxRelevanceQuestions() {
		return false
	}
	relevanceAsked.n[session]++
	return true
}

// answer applies a relevant answer at the attribution bar, for an
// organization's handle under attribution auto, and keeps any other on the
// account as advice.
func (u *usernames) answer(ctx context.Context, e *et.Event, s seed, h hit, acct *dbt.Entity,
	q *et.AccountRelevanceQuestion, a et.AccountRelevanceAnswer, by string) {
	sess := e.Session
	var cites []string
	for _, c := range a.Cites {
		if c >= 1 && c <= len(q.Evidence) {
			cites = append(cites, q.Evidence[c-1])
		}
	}
	// "relevance" is written last, once the answer is recorded and applied,
	// so a reader that sees it sees the whole answer
	defer support.AddProperty(ctx, sess, acct, "relevance", a.Relevance)
	support.AddProperty(ctx, sess, acct, "relevance_by", by)
	support.AddProperty(ctx, sess, acct, "relevance_confidence", strconv.Itoa(a.Confidence))
	support.AddProperty(ctx, sess, acct, "relevance_reason", a.Reason)
	if len(cites) > 0 {
		support.AddProperty(ctx, sess, acct, "relevance_cites", strings.Join(cites, "; "))
	}

	mode, _, _ := sess.Config().AIAttribution(os.LookupEnv)
	if mode != config.AttributionAuto || a.AdviceOnly || a.Relevance != et.AccountRelevant ||
		s.kind != semantics.SeedOrganization ||
		s.owner == nil || a.Confidence < u.bar(e, s) {
		sess.Log().Info("username lead judged "+a.Relevance+" ("+by+"), kept as advice", "platform",
			h.platform.Platform, "handle", h.handle, "confidence", a.Confidence, "reason", a.Reason,
			slog.Group("plugin", "name", u.name))
		return
	}

	support.AddProperty(ctx, sess, acct, "verified", "true")
	support.AddProperty(ctx, sess, acct, "verified_by", by)
	support.AddProperty(ctx, sess, acct, "verified_confidence", strconv.Itoa(a.Confidence))
	support.AddSource(ctx, sess, acct, u.source)
	support.Link(ctx, sess, s.owner, "account", acct, u.source)
	sess.Log().Info("username lead judged relevant ("+by+") and linked", "platform", h.platform.Platform,
		"handle", h.handle, "confidence", a.Confidence, "reason", a.Reason, slog.Group("plugin", "name", u.name))
}

// anchor is one of the scope's anchors a lead may share words with: the
// subject's name, one of its addresses or one of its domains
// (ai.AnchorName, AnchorAddress, AnchorDomain).
type anchor struct{ kind, text string }

// relevanceQuestion gathers what is known: how the handle was taken, what
// the profile says of itself, and the scope's anchors (the subject's name,
// its domains and its addresses), which it also returns.
func (u *usernames) relevanceQuestion(ctx context.Context, e *et.Event, f support.Footprint, s seed,
	h hit) (*et.AccountRelevanceQuestion, []anchor) {
	q := &et.AccountRelevanceQuestion{Platform: h.platform.Platform, Handle: h.handle,
		Profile: h.platform.Check.ProfileFor(h.handle), Subject: s.from.Asset.Key()}
	add := func(format string, args ...any) {
		if len(q.Evidence) < relevanceEvidenceMax {
			q.Evidence = append(q.Evidence, fmt.Sprintf(format, args...))
		}
	}

	add("the handle %q was taken from the %s %s, as a %s's handle", h.handle, s.from.Asset.AssetType(),
		s.from.Asset.Key(), s.kind)
	parts := support.ProfileParts(h.body)
	for _, part := range semantics.ProfileSummaryParts {
		for _, v := range parts[part] {
			add("the profile's %s is %q", part, v)
		}
	}
	n := 0
	for _, l := range support.ProfileLinks(h.body) {
		if offPlatformLink(h.platform, l) && n < maxSummaryLinks {
			add("the profile links %s", l)
			n++
		}
	}

	var anchors []anchor
	if s.owner != nil {
		if name := subjectName(s.owner); name != "" {
			q.Subject = name
			add("the subject's name is %q", name)
			anchors = append(anchors, anchor{ai.AnchorName, name})
		}
		for _, addr := range subjectAddresses(ctx, e.Session, s.owner) {
			add("the subject is at %q", addr)
			anchors = append(anchors, anchor{ai.AnchorAddress, addr})
		}
	}
	for i, d := range f {
		if i >= 5 {
			break
		}
		add("the subject's domains include %s", d)
		anchors = append(anchors, anchor{ai.AnchorDomain, d})
	}
	return q, anchors
}

// subjectName is an organization's or a person's name.
func subjectName(ent *dbt.Entity) string {
	switch a := ent.Asset.(type) {
	case *oamorg.Organization:
		return a.Name
	case *oampeop.Person:
		return a.FullName
	}
	return ""
}

// subjectAddresses are the street addresses an organization gives as its
// own.
func subjectAddresses(ctx context.Context, sess et.Session, ent *dbt.Entity) []string {
	if _, ok := ent.Asset.(*oamorg.Organization); !ok {
		return nil
	}
	edges, err := sess.DB().OutgoingEdges(ctx, ent, time.Time{}, "legal_address", "hq_address", "location")
	if err != nil {
		return nil
	}
	var out []string
	for _, edge := range edges {
		if len(out) >= 3 {
			break
		}
		to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil || to == nil {
			continue
		}
		if sa, ok := to.Asset.(*oamcon.StreetAddress); ok && sa.Address != "" {
			out = append(out, sa.Address)
		}
	}
	return out
}

// inCommon returns the kinds of anchor that share a word of four or more
// letters with what the profile says of itself, other than the handle itself
// and common words, or none. A lead that shares nothing with the scope is
// someone else's as far as anyone can tell.
func inCommon(anchors []anchor, h hit) []string {
	handle := strings.ToLower(h.handle)
	said := map[string]bool{}
	parts := support.ProfileParts(h.body)
	for _, vals := range parts {
		for _, v := range vals {
			for _, w := range words(v) {
				said[w] = true
			}
		}
	}
	for _, l := range support.ProfileLinks(h.body) {
		if offPlatformLink(h.platform, l) {
			for _, w := range words(linkHost(l)) {
				said[w] = true
			}
		}
	}

	var kinds []string
	for _, a := range anchors {
		for _, w := range words(a.text) {
			if w != handle && !commonWords[w] && said[w] {
				if !slices.Contains(kinds, a.kind) {
					kinds = append(kinds, a.kind)
				}
				break
			}
		}
	}
	return kinds
}

// words are the words of s, in lower case, of four letters or more.
func words(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if len([]rune(w)) >= 4 {
			out = append(out, w)
		}
	}
	return out
}

// commonWords are words too common in names, places and hosts to show that
// a profile and the scope have anything in common.
var commonWords = map[string]bool{"corp": true, "corporation": true, "company": true,
	"group": true, "limited": true, "holdings": true, "international": true, "global": true, "services": true,
	"solutions": true, "technologies": true, "technology": true, "systems": true, "university": true,
	"college": true, "school": true, "institute": true, "foundation": true, "association": true,
	"center": true, "centre": true, "street": true, "road": true, "avenue": true, "suite": true, "north": true,
	"south": true, "east": true, "west": true, "united": true, "states": true, "america": true,
	"https": true, "http": true, "info": true}
