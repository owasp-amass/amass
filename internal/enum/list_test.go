// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	client "github.com/owasp-amass/amass/v5/engine/api/client/v1"
)

func TestNeedsEngine(t *testing.T) {
	cases := map[string]struct {
		args []string
		want bool
	}{
		"no arguments":  {nil, false},
		"list":          {[]string{"-list"}, false},
		"list sources":  {[]string{"-list-sources"}, false},
		"list with dir": {[]string{"-dir", "/tmp/x", "-list-sources"}, false},
		"help":          {[]string{"-h"}, false},
		"bad flag":      {[]string{"-nosuchflag"}, false},
		"domain":        {[]string{"-d", "example.com"}, true},
		"active domain": {[]string{"-active", "-d", "example.com"}, true},
		"plan":          {[]string{"-d", "example.com", "-plan"}, false},
	}
	for name, c := range cases {
		if got := NeedsEngine(c.args); got != c.want {
			t.Errorf("%s: NeedsEngine(%v) = %v, want %v", name, c.args, got, c.want)
		}
	}
}

func TestPrintDataSources(t *testing.T) {
	var out bytes.Buffer
	printDataSources(&out, []string{"AMASS_SECRET_SHODAN_APIKEY=k"})

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 10 {
		t.Fatalf("only %d plugins were listed", len(lines))
	}

	// the data sources come first, and the other plugins after a blank line
	var shodan, censys, bimi, others bool
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 0 {
			others = true
			continue
		}
		switch f[0] {
		case "Shodan":
			shodan = !others && strings.Contains(l, "credentials in the environment")
		case "Censys":
			censys = strings.Contains(l, "needs username, secret")
		case "BIMI":
			bimi = others && len(f) == 1
		}
	}
	if !shodan || !censys || !bimi {
		t.Fatalf("shodan from the environment %v, censys needs keys %v, BIMI listed %v:\n%s", shodan, censys, bimi,
			out.String())
	}
}

// With no engine answering, listing its enumerations says so.
func TestPrintSessionsWithoutAnEngine(t *testing.T) {
	cfg := config.NewConfig()
	cfg.EngineAPI = &config.EngAPI{URL: "http://127.0.0.1:1"}
	var out bytes.Buffer
	if err := printSessions(cfg, &out); err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Errorf("printSessions = %v", err)
	}
}

// A client waits for an engine that is still starting, says so once, and
// gives up on one that never answers.
func TestWaitForEngine(t *testing.T) {
	old := engineRetry
	engineRetry = 10 * time.Millisecond
	t.Cleanup(func() { engineRetry = old })

	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	c, _ := client.NewClient(srv.URL)
	defer c.Close()
	var out bytes.Buffer
	if !waitForEngine(c, srv.URL, time.Minute, &out) || asked.Load() != 3 {
		t.Fatalf("waited %d checks, want the third to answer", asked.Load())
	}
	if n := strings.Count(out.String(), "Waiting for the engine"); n != 1 {
		t.Errorf("told %d times that it waits, want once: %q", n, out.String())
	}

	none, _ := client.NewClient("http://127.0.0.1:1")
	defer none.Close()
	if waitForEngine(none, "http://127.0.0.1:1", 30*time.Millisecond, &out) {
		t.Error("an engine that never answers was reported ready")
	}
}

func TestEngineArgsPassTheDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	got, err := EngineArgs([]string{"-d", "example.com", "-dir", "out"})
	if want := []string{"-dir", filepath.Join(wd, "out")}; err != nil || !slices.Equal(got, want) {
		t.Errorf("EngineArgs = %q, %v; want %q", got, err, want)
	}
	if got, err := EngineArgs([]string{"-d", "example.com"}); err != nil || len(got) != 0 {
		t.Errorf("no directory gave the engine %q, %v", got, err)
	}
}

func TestDataDirNotice(t *testing.T) {
	ours, theirs := t.TempDir(), t.TempDir()
	for _, same := range []string{"", ours, ours + string(filepath.Separator)} {
		if got := dataDirNotice(same, ours); got != "" {
			t.Errorf("the engine's %q gave a notice: %s", same, got)
		}
	}

	got := dataDirNotice(theirs, ours)
	if !strings.Contains(got, theirs) || !strings.Contains(got, ours) {
		t.Errorf("the notice names not both directories: %q", got)
	}
}
