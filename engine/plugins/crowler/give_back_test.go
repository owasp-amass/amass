// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// A site the CROWler cannot crawl goes back to the built-in crawler, with
// why, and its Source is removed all the same.
func TestJobGivesASiteBack(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(f *fakeCROWler)
		wait    time.Duration
		want    string
		removed int
	}{
		"the crawl ends as an error": {func(f *fakeCROWler) { f.endAs = "error" }, time.Minute,
			"ended as error: the browser did not start", 1},
		"the crawl reads nothing": {func(*fakeCROWler) {}, time.Minute, "read no page", 1},
		"the crawl does not finish": {func(f *fakeCROWler) { f.finishAfter = 0 }, 40 * time.Millisecond,
			"did not finish within", 1},
		"a source Amass did not add": {func(f *fakeCROWler) {
			f.sources[site] = &fakeSource{id: 77, url: site, state: "completed"}
		}, time.Minute, "Amass did not add", 0},
	} {
		p, f, _, _, e := crowlerEvent(t)
		tc.prepare(f)
		j, why := newJob(p, e, tc.wait)
		j.run(context.Background())

		if len(*why) != 1 || !strings.Contains((*why)[0], tc.want) {
			t.Errorf("%s: given back for %v, want %q", name, *why, tc.want)
		}
		if len(f.removed) != tc.removed {
			t.Errorf("%s: removed %v", name, f.removed)
		}
		if name == "a source Amass did not add" && (len(f.added) != 0 || len(f.sources) != 1) {
			t.Errorf("%s: the owner's source was touched: added %v, left %v", name, f.added, f.sources)
		}
	}
}

// A site whose protection sent the CROWler's browser a challenge in place of
// a page is given back: the challenge is not stored as the page, and the
// built-in crawler, a plain client, may be answered with the site.
func TestJobGivesBackASiteThatSentAChallenge(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	var logged bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	const challenge = `<html><head><title>Just a moment...</title></head><body>
<a href="https://protection.example.net/privacy">Privacy</a></body></html>`
	f.site[site] = []map[string]any{fakePage(site, "Just a moment...", "https://protection.example.net/privacy")}
	f.kept[site] = []map[string]any{fakeObject(site, challenge, nil,
		fakeAnswer("Document", site, 0, map[string]string{"cf-mitigated": "challenge", "server": "edge"}))}
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 1 || !strings.Contains((*why)[0], "a challenge in place of 1 of its pages") {
		t.Errorf("given back for %v", *why)
	}
	if strings.Contains(logged.String(), "site crawled by the CROWler") || len(f.removed) != 1 {
		t.Errorf("logged %s, removed %v", logged.String(), f.removed)
	}
	if ents, _ := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0, dbt.ContentFilters{
		"url": "https://protection.example.net/privacy"}); len(ents) != 0 {
		t.Error("a link of the challenge was stored")
	}
}

// errorPage is a page as a browser draws one for a site it could not read.
const errorPage = `<html><head><title>Privacy error</title></head><body>
<a href="https://browser.example.net/help">Learn more</a></body></html>`

// A site whose certificate the CROWler's browser refuses, or that it cannot
// reach, is given back: what the CROWler holds is the browser's own error
// page, so neither it nor the image taken of it is stored as the site's.
func TestJobGivesBackASiteTheBrowserGotNoAnswerFrom(t *testing.T) {
	for failure, want := range map[string]string{"tls": "refused the site's certificate",
		"dns": "could not find the site's address", "": "got no answer from the site"} {
		p, f, sess, _, e := crowlerEvent(t)
		dir := t.TempDir()
		sess.Config().CROWler.Images = dir
		if err := os.WriteFile(filepath.Join(dir, screenshotName(1, site)), []byte("an image"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.site[site] = []map[string]any{fakePage(site, "Privacy error", "https://browser.example.net/help")}
		f.kept[site] = []map[string]any{unanswered(fakeObject(site, errorPage, nil), failure)}
		j, why := newJob(p, e, time.Minute)
		j.run(context.Background())

		if len(*why) != 1 || !strings.Contains((*why)[0], want) {
			t.Errorf("%q: given back for %v, want %q", failure, *why, want)
		}
		if len(f.removed) != 1 {
			t.Errorf("%q: the source was left with the CROWler", failure)
		}
		home := urlEntity(t, sess, site)
		if files := related(t, sess, home, "file"); len(files) != 0 {
			t.Errorf("%q: the error page was stored: %v", failure, files)
		}
		if got := propertyValues(t, sess, home, semantics.ScreenshotProperty); len(got) != 0 || j.shot {
			t.Errorf("%q: the start page was marked with %v", failure, got)
		}
		if ents, _ := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0, dbt.ContentFilters{
			"url": "https://browser.example.net/help"}); len(ents) != 0 {
			t.Errorf("%q: a link of the error page was stored", failure)
		}
	}
}

// A page the browser got no answer for is left out alone: the site's other
// pages are stored, and the site stays the CROWler's. An answer that the
// network log holds counts whatever the outcome says.
func TestJobLeavesOutAPageTheBrowserGotNoAnswerFor(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	const about, down = site + "about", site + "down"
	f.site[site] = []map[string]any{fakePage(site, "Home"), fakePage(about, "About"), fakePage(down, "Privacy error")}
	f.kept[site] = []map[string]any{
		unanswered(fakeObject(site, "<html><title>Home</title></html>", nil, fakeAnswer("Document", site, 200, nil)), ""),
		fakeObject(about, "<html><title>About</title></html>", nil, fakeAnswer("Document", about, 200, nil)),
		unanswered(fakeObject(down, errorPage, nil), ""),
	}
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 0 {
		t.Fatalf("the site was given back: %v", *why)
	}
	for u, want := range map[string]int{site: 1, about: 1, down: 0} {
		if files := related(t, sess, urlEntity(t, sess, u), "file"); len(files) != want {
			t.Errorf("files of %s = %v, want %d", u, files, want)
		}
	}
	if len(j.unanswered) != 1 {
		t.Errorf("unanswered = %v", j.unanswered)
	}
}
