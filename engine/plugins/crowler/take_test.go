// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
)

// Every site is handed over as soon as it is found: the CROWler queues them
// itself. With options.crowler sites set, the session keeps no more than
// that many with the CROWler at once.
func TestTakeHandsSitesOverAtOnce(t *testing.T) {
	for name, tc := range map[string]struct{ sites, held int }{"no cap": {0, 2}, "a cap of one": {1, 1}} {
		p, f, sess, _, e := crowlerEvent(t)
		sess.Config().CROWler.Sites = tc.sites
		f.mu.Lock()
		f.finishAfter = 0 // no crawl finishes until the test lets it
		f.mu.Unlock()
		for _, host := range []string{"www.example.com", "app.example.com"} {
			if !p.Take(e, host, func(string) {}) {
				t.Fatalf("%s: %s was not taken", name, host)
			}
		}
		added := func() int {
			f.mu.Lock()
			defer f.mu.Unlock()
			return len(f.added)
		}
		for deadline := time.Now().Add(5 * time.Second); added() < tc.held; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the CROWler was given %d sites, want %d", name, added(), tc.held)
			}
			time.Sleep(2 * time.Millisecond)
		}
		// with a cap, the second site waits here for the first to finish
		time.Sleep(50 * time.Millisecond)
		if n := added(); n != tc.held {
			t.Errorf("%s: the CROWler holds %d sites with none finished, want %d", name, n, tc.held)
		}

		f.mu.Lock()
		f.finishAfter = 1
		f.mu.Unlock()
		for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the jobs did not finish", name)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if n := added(); n != 2 {
			t.Errorf("%s: the CROWler was given %d sites in all, want 2", name, n)
		}
	}
}

// A site the CROWler has not begun when the run has had nothing left but
// background work for its hold goes back to the built-in crawler, and its
// Source is removed.
func TestTakeGivesBackASiteNotBegunWhenTheRunIsHeld(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	none := time.Duration(0)
	sess.Config().BackgroundHold = &none
	f.mu.Lock()
	f.startAfter = 1 << 30 // its turn never comes
	f.mu.Unlock()

	var mu sync.Mutex
	var why []string
	if !p.Take(e, "www.example.com", func(w string) {
		mu.Lock()
		defer mu.Unlock()
		why = append(why, w)
	}) {
		t.Fatal("the site was not taken")
	}
	for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the job did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(why) != 1 || !strings.Contains(why[0], "had not begun its crawl") || len(f.removed) != 1 {
		t.Errorf("given back for %v, removed %v", why, f.removed)
	}
}

// The CROWler is used only when options.crowler can be used, its account is
// stored and it answers as ready; anything else leaves the built-in crawler
// crawling, and never fails.
func TestReady(t *testing.T) {
	p, _, _, _, e := crowlerEvent(t)
	if !p.Ready(e) {
		t.Fatal("a configured, ready CROWler is not used")
	}

	for name, spoil := range map[string]func(f *fakeCROWler, cfg *config.Config){
		"no section":         func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler = nil },
		"turned off":         func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler.Off = true },
		"a section in error": func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler.Problem = "url is not set" },
		"no account":         func(_ *fakeCROWler, cfg *config.Config) { cfg.DataSrcConfigs = nil },
		"a refused account":  func(f *fakeCROWler, _ *config.Config) { f.pass = "another" },
		"not ready":          func(f *fakeCROWler, _ *config.Config) { f.ready = false },
		"a passive session":  func(_ *fakeCROWler, cfg *config.Config) { cfg.Active = false },
		"an address not served": func(_ *fakeCROWler, cfg *config.Config) {
			cfg.CROWler.URL = "https://nothing.example.com"
		},
	} {
		p, f, sess, _, e := crowlerEvent(t)
		spoil(f, sess.Config())
		if p.Ready(e) {
			t.Errorf("%s: the CROWler is used", name)
		}
		if p.Take(e, "www.example.com", func(string) {}) {
			t.Errorf("%s: a site was taken", name)
		}
		if len(f.added) != 0 {
			t.Errorf("%s: a site was handed over", name)
		}
	}
}

// A CROWler that was down is asked again once its answer is old, and used
// when it has come up.
func TestReadyAsksAgain(t *testing.T) {
	old := readyFor
	readyFor = 20 * time.Millisecond
	t.Cleanup(func() { readyFor = old })

	p, f, _, _, e := crowlerEvent(t)
	f.mu.Lock()
	f.ready = false
	f.mu.Unlock()
	if p.Ready(e) {
		t.Fatal("a CROWler that is down is used")
	}
	f.mu.Lock()
	f.ready = true
	f.mu.Unlock()
	if p.Ready(e) {
		t.Error("the answer was not kept for its time")
	}
	time.Sleep(30 * time.Millisecond)
	if !p.Ready(e) {
		t.Error("a CROWler that came up is not used")
	}
}

// Take queues the site and returns at once; its pages arrive in the
// background.
func TestTakeCrawlsInTheBackground(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	f.site[site] = []map[string]any{fakePage(site, "Home", site+"about")}
	if !p.Take(e, "WWW.example.com",
		func(why string) { t.Errorf("given back: %s", why) }) {
		t.Fatal("the site was not taken")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(related(t, sess, urlEntity(t, sess, site), "file")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the pages were not stored")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for sess.Stats().Background() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the job did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
