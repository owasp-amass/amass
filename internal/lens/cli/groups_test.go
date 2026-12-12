// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLensAndReviewCommands(t *testing.T) {
	var out, errout bytes.Buffer
	if err := RunReview(nil, &out, &errout, []string{"signals"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Why it counts") || errout.Len() != 0 {
		t.Errorf("review signals: out %q, errout %q", out.String()[:min(80, out.Len())], errout.String())
	}

	// Flags come after the name.
	out.Reset()
	// the journal is the local database's, in a directory of the test's own
	dir := t.TempDir()
	journal := filepath.Join(dir, "review.jsonl")
	if err := RunReview(nil, &out, &errout, []string{"proposals", "-dir", dir, "-journal", journal}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No ownership proposals") {
		t.Errorf("review proposals: %q", out.String())
	}

	// Flags may also come first, as compose passes -config.
	out.Reset()
	if err := RunReview(nil, &out, &errout, []string{"-dir", dir, "-journal", journal, "-format", "text",
		"proposals"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No ownership proposals") {
		t.Errorf("flags first: %q", out.String())
	}

	if err := RunLens(nil, &out, &errout, nil); err == nil {
		t.Error("amass lens ran without a name")
	} else {
		for name := range lensOps {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("lens usage lacks %s: %v", name, err)
			}
		}
	}
	if err := RunLens(nil, &out, &errout, []string{"ask"}); err == nil {
		t.Error("amass lens ran an AI operation")
	}
	if err := RunReview(nil, &out, &errout, []string{"family"}); err == nil {
		t.Error("amass review ran a lens")
	}
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"":                     {},
		"2026-11-01":           time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		"2026-11-01T08:00:00Z": time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC),
		"7d":                   now.AddDate(0, 0, -7),
		"72h":                  now.Add(-72 * time.Hour),
	} {
		got, err := parseSince(in, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseSince(%q) = %s, %v; want %s", in, got, err, want)
		}
	}
	if _, err := parseSince("last week", now); err == nil {
		t.Error("an unreadable -since was accepted")
	}
}

// A review command's word follows it: the kind of signals to document, or
// the ID of the proposal or lead, with flags before or after it.
func TestReviewCommandsTakeAWord(t *testing.T) {
	for _, kind := range []string{"ownership", "duplicates", "domains", "nets"} {
		var out, errout bytes.Buffer
		if err := RunReview(nil, &out, &errout, []string{"signals", kind, "-format", "text"}); err != nil ||
			out.Len() == 0 {
			t.Errorf("review signals %s: %v", kind, err)
		}
	}
	var out, errout bytes.Buffer
	if err := RunReview(nil, &out, &errout, []string{"signals", "others"}); err == nil ||
		!strings.Contains(err.Error(), signalKinds) {
		t.Errorf("an unknown kind of signals: %v", err)
	}
	for _, gone := range []string{"duplicate-signals", "horizontal-signals", "infrastructure-signals",
		"signal-precision"} {
		if err := RunReview(nil, &out, &errout, []string{gone}); err == nil ||
			!strings.Contains(err.Error(), "unknown review") {
			t.Errorf("amass review %s still runs: %v", gone, err)
		}
	}

	dir := t.TempDir()
	journal := filepath.Join(dir, "review.jsonl")
	err := RunReview(nil, &out, &errout, []string{"lead", "-dir", dir, "-journal", journal})
	if err == nil || !strings.Contains(err.Error(), "usage: amass review lead") {
		t.Errorf("a lead with no ID: %v", err)
	}
	// the ID is taken wherever it stands among the flags
	for _, args := range [][]string{
		{"lead", "doclead:run:1", "-dir", dir, "-journal", journal},
		{"lead", "-dir", dir, "doclead:run:1", "-journal", journal},
		{"-dir", dir, "-journal", journal, "lead", "doclead:run:1"},
	} {
		err := RunReview(nil, &out, &errout, args)
		if err != nil && (strings.Contains(err.Error(), "usage:") || strings.Contains(err.Error(), "not defined")) {
			t.Errorf("%v: the ID was not taken: %v", args, err)
		}
	}
	// the flag the ID replaced is gone, and a lens takes no word
	if err := RunReview(nil, &out, &errout, []string{"approve", "-proposal", "own-1"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("-proposal is still a flag: %v", err)
	}
	if err := RunLens(nil, &out, &errout, []string{"family", "stray"}); err == nil {
		t.Error("a lens took a word")
	}
}

// Each group takes its own flags: a lens has no reviewer, a review no
// subject, and a database scan neither a reviewer nor a lens's limits.
func TestGroupsTakeTheirOwnFlags(t *testing.T) {
	for _, c := range []struct {
		run  func([]string) error
		args []string
	}{
		{func(a []string) error { return RunLens(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"family", "-reviewer", "me"}},
		{func(a []string) error { return RunLens(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"family", "-only"}},
		{func(a []string) error { return RunDB(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"dup-orgs", "-max-assets", "5"}},
		{func(a []string) error { return RunDB(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"dup-orgs", "-reviewer", "me"}},
		{func(a []string) error { return RunReview(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"proposals", "-d", "acme.example"}},
		{func(a []string) error { return RunReview(nil, &bytes.Buffer{}, &bytes.Buffer{}, a) },
			[]string{"proposals", "-with-org", "Acme"}},
	} {
		if err := c.run(c.args); err == nil || !strings.Contains(err.Error(), "not defined") {
			t.Errorf("%v was accepted: %v", c.args, err)
		}
	}
}
