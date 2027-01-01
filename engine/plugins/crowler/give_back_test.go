// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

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
