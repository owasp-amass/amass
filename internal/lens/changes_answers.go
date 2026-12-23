// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// The crawler keeps a page's answer (http_response on its URL) as one record
// while it stays the same and adds a record when its status or headers
// change, so a URL's records, in the order they were first stored, are the
// page's history. The changes lens compares each answer first stored since
// its time with the one before it from the same collector (collectors keep
// different headers), for at most crawledPagesPerHost pages of
// each of the subject's hosts, and reports what changed: the hardening the
// headers lens checks (lost or gained), the status, and the software the
// headers name.

// maxAnswerChanges bounds the changed answers a report lists.
const maxAnswerChanges = 100

// AnswerChange is a crawled page whose answer changed.
type AnswerChange struct {
	URL string `json:"url"`
	// At is when the new answer was first stored.
	At time.Time `json:"at"`
	// Status is the old and new status ("200 -> 301") when it changed.
	Status string `json:"status,omitempty"`
	// Lost and Gained are the hardening checks of the headers lens the page
	// stopped or started passing, by header ("Content-Security-Policy",
	// "cookie flags").
	Lost   []string `json:"lost,omitempty"`
	Gained []string `json:"gained,omitempty"`
	// SoftwareBefore and SoftwareAfter are the software the old and new
	// headers name, when that changed.
	SoftwareBefore []string `json:"software_before,omitempty"`
	SoftwareAfter  []string `json:"software_after,omitempty"`
}

// storedAnswer is one stored answer of a URL.
type storedAnswer struct {
	httpAnswer
	first     time.Time
	collector string
}

// answerChanges returns the changed answers of the subject's hosts' crawled
// pages first stored after since, newest first, and whether the list was
// cut at maxAnswerChanges.
func answerChanges(ctx context.Context, g graph.Graph, owned map[string]graph.Asset, order []string,
	since time.Time) ([]AnswerChange, bool) {
	var out []AnswerChange
	for _, id := range order {
		host := owned[id]
		if host.Type != "FQDN" || ctx.Err() != nil {
			continue
		}
		edges, err := g.Edges(ctx, host.ID, "in", "domain", time.Time{})
		if err != nil {
			continue
		}
		read := 0
		for _, e := range edges {
			if read >= crawledPagesPerHost() {
				break
			}
			u, err := g.GetAsset(ctx, e.FromID)
			if err != nil || u.Type != "URL" {
				continue
			}
			read++
			out = append(out, urlChanges(ctx, g, u, since)...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.After(out[j].At)
		}
		return out[i].URL < out[j].URL
	})
	if len(out) > maxAnswerChanges {
		return out[:maxAnswerChanges], true
	}
	return out, false
}

// urlChanges compares each of a URL's answers first stored after since with
// the one the same collector stored before it: a browser-based crawler keeps
// fewer headers than the light one (no Set-Cookie), so one's answer against
// the other's would report a change the site never made. A change both
// collectors saw on one day is reported once.
func urlChanges(ctx context.Context, g graph.Graph, u graph.Asset, since time.Time) []AnswerChange {
	answers := storedAnswers(ctx, g, u.ID)
	raw := graph.ContentString(u, "url")
	https := strings.HasPrefix(strings.ToLower(raw), "https://")
	var out []AnswerChange
	last := map[string]storedAnswer{}
	for _, next := range answers {
		prev, ok := last[next.collector]
		last[next.collector] = next
		if !ok || !next.first.After(since) {
			continue
		}
		c, ok := compareAnswers(prev, next, https)
		if !ok {
			continue
		}
		c.URL, c.At = maskQuery(raw), next.first
		if !slices.ContainsFunc(out, c.sameChange) {
			out = append(out, c)
		}
	}
	return out
}

// sameChange reports whether two changes of one URL are the same change,
// seen on the same day.
func (c AnswerChange) sameChange(o AnswerChange) bool {
	return c.At.UTC().Format(time.DateOnly) == o.At.UTC().Format(time.DateOnly) && c.Status == o.Status &&
		slices.Equal(c.Lost, o.Lost) && slices.Equal(c.Gained, o.Gained) &&
		slices.Equal(c.SoftwareBefore, o.SoftwareBefore) && slices.Equal(c.SoftwareAfter, o.SoftwareAfter)
}

// storedAnswers returns a URL's stored answers in the order they were first
// stored. An answer without a first-stored time is dated by its last.
func storedAnswers(ctx context.Context, g graph.Graph, id string) []storedAnswer {
	evidence, err := g.Evidence(ctx, id, 100)
	if err != nil {
		return nil
	}
	var out []storedAnswer
	for _, ev := range evidence {
		if a, ok := responseAnswer(ev); ok {
			out = append(out, storedAnswer{httpAnswer: a, first: cmp.Or(ev.CreatedAt, ev.LastSeen),
				collector: ev.Collector})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].first.Before(out[j].first) })
	return out
}

// compareAnswers says what changed from prev to next, and false when none
// of what the lens reports did. Hardening is compared only when both
// answers are of one kind (a page, or a redirect), since a redirect is not
// expected to carry a page's headers, and cookie flags only when both set a
// cookie: an answer that sets none neither lost nor gained them.
func compareAnswers(prev, next storedAnswer, https bool) (AnswerChange, bool) {
	var c AnswerChange
	if prev.Status != next.Status {
		c.Status = strconv.Itoa(prev.Status) + " -> " + strconv.Itoa(next.Status)
	}
	if redirectStatus(prev.Status) == redirectStatus(next.Status) {
		before, after := hardeningGaps(prev, https), hardeningGaps(next, https)
		if len(prev.cookies()) == 0 || len(next.cookies()) == 0 {
			delete(before, cookieFlags)
			delete(after, cookieFlags)
		}
		for name := range after {
			if !before[name] {
				c.Lost = append(c.Lost, name)
			}
		}
		for name := range before {
			if !after[name] {
				c.Gained = append(c.Gained, name)
			}
		}
		sort.Strings(c.Lost)
		sort.Strings(c.Gained)
	}
	before, after := answerSoftware(prev), answerSoftware(next)
	if !slices.Equal(before, after) {
		c.SoftwareBefore, c.SoftwareAfter = before, after
	}
	return c, c.Status != "" || len(c.Lost) > 0 || len(c.Gained) > 0 || c.SoftwareAfter != nil ||
		c.SoftwareBefore != nil
}

// redirectStatus reports whether a status is a redirect.
func redirectStatus(status int) bool { return status >= 300 && status < 400 }

// cookieFlags names the gap of a cookie set without Secure or HttpOnly.
const cookieFlags = "cookie flags"

// hardeningGaps returns the headers lens's gaps in an answer, by header
// name (cookieFlags for a cookie without its flags).
func hardeningGaps(a storedAnswer, https bool) map[string]bool {
	out := map[string]bool{}
	for _, gap := range evaluateHeaders(a.httpAnswer, https, redirectStatus(a.Status)) {
		name := gap.header
		if name == "" {
			name = cookieFlags
		}
		out[name] = true
	}
	return out
}

// answerSoftware returns the software an answer's headers name, sorted.
func answerSoftware(a storedAnswer) []string {
	var out []string
	for _, p := range identifyProductsIn("", "", a.httpAnswer) {
		graph.AddUnique(&out, p.Label())
	}
	sort.Strings(out)
	return out
}
