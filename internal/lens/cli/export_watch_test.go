// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// fakeRuns answers the runs it holds, as a database does: those started
// at or after since.
type fakeRuns struct {
	runs []graph.CollectionRun
	err  error
}

func (f *fakeRuns) CollectionRuns(_ context.Context, since time.Time, _ int) ([]graph.CollectionRun, error) {
	var out []graph.CollectionRun
	for _, r := range f.runs {
		if !r.StartedAt.Before(since) {
			out = append(out, r)
		}
	}
	return out, f.err
}

func finished(id string, start, end time.Time, domains ...string) graph.CollectionRun {
	r := graph.CollectionRun{ID: id, Tool: "amass", Status: graph.RunFinished, StartedAt: start, FinishedAt: end}
	for _, d := range domains {
		r.Scope = append(r.Scope, graph.RunTarget{Type: "FQDN", Key: d})
	}
	r.Scope = append(r.Scope, graph.RunTarget{Type: "IPAddress", Key: "198.51.100.7"})
	return r
}

// The watcher delivers for each domain of a run that finished after it
// first started, oldest first, once, and remembers its place across a
// restart; a stopped run, another tool's run and one that ended before
// it started are left alone, and a delivery that fails stops nothing.
func TestRunWatcher(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	now := t0
	runs := &fakeRuns{runs: []graph.CollectionRun{
		finished("before", t0.Add(-2*time.Hour), t0.Add(-time.Hour), "old.owasp.org"),
	}}
	var out bytes.Buffer
	var got []string
	path := filepath.Join(t.TempDir(), watchStateFile)
	newWatcher := func() *runWatcher {
		return &runWatcher{runs: runs, path: path, every: time.Millisecond, now: func() time.Time { return now },
			out: &out, deliver: func(_ context.Context, d string) error {
				got = append(got, d)
				if d == "utica.edu" {
					return errors.New("1 of 2 deliveries failed: tickets to jira: refused")
				}
				return nil
			}}
	}
	w := newWatcher()
	st, err := w.loadState()
	if err != nil || !st.Mark.Equal(t0) {
		t.Fatalf("first place %v, %v", st, err)
	}
	if err := w.poll(context.Background(), &st); err != nil || len(got) != 0 {
		t.Fatalf("a run that ended before the watcher started was delivered for: %v, %v", got, err)
	}

	end := t0.Add(30 * time.Minute)
	stopped := finished("stopped", t0, end, "dev.owasp.org")
	stopped.Status = "stopped"
	other := finished("other", t0, end, "other.owasp.org")
	other.Tool = "scanner"
	runs.runs = append(runs.runs, finished("b", t0, end, "owasp.org", "utica.edu", "OWASP.org"),
		finished("a", t0.Add(time.Minute), t0.Add(10*time.Minute), "sunypoly.edu"), stopped, other,
		finished("running", t0, time.Time{}, "www.owasp.org"))
	now = t0.Add(time.Hour)
	if err := w.poll(context.Background(), &st); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "sunypoly.edu owasp.org utica.edu" {
		t.Errorf("delivered for %v", got)
	}
	if !strings.Contains(out.String(), "Deliveries for utica.edu: 1 of 2 deliveries failed") ||
		!strings.Contains(out.String(), "The enumeration b finished at") {
		t.Errorf("said:\n%s", out.String())
	}

	// a restart reads the place kept: nothing is delivered twice, and a run
	// that ends at the same moment as the last is still delivered for
	got = nil
	runs.runs = append(runs.runs, finished("c", t0, end, "sunyit.edu"))
	w = newWatcher()
	st, err = w.loadState()
	if err != nil || !st.Mark.Equal(end) || strings.Join(st.AtMark, ",") != "b" {
		t.Fatalf("kept place %+v, %v", st, err)
	}
	if err := w.poll(context.Background(), &st); err != nil || strings.Join(got, " ") != "sunyit.edu" {
		t.Errorf("after a restart: %v, %v", got, err)
	}

	// a run with no domain is said and passed over
	got = nil
	runs.runs = append(runs.runs, graph.CollectionRun{ID: "nets", Tool: "amass", Status: graph.RunFinished,
		StartedAt: t0, FinishedAt: end.Add(time.Minute),
		Scope: []graph.RunTarget{{Type: "Netblock", Key: "192.0.2.0/24"}}})
	if err := w.poll(context.Background(), &st); err != nil || len(got) != 0 ||
		!strings.Contains(out.String(), "no domain in its scope") {
		t.Errorf("a run of networks: %v, %v", got, err)
	}

	// a look that fails is said, and the watcher goes on until it is stopped
	runs.err = errors.New("the database is away")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := newWatcher().watch(ctx); err != nil || !strings.Contains(out.String(), "the database is away") ||
		!strings.Contains(out.String(), "Stopped watching.") {
		t.Errorf("watch: %v\n%s", err, out.String())
	}
}

func TestWatchRefusesASubject(t *testing.T) {
	err := watchExports(runConfig(), &fakeRuns{}, nil, &exportRunner{}, filepath.Join(t.TempDir(), "j.jsonl"),
		time.Minute, true)
	if err == nil || !strings.Contains(err.Error(), "-d and -org are for a run of their own") {
		t.Errorf("-watch with -d: %v", err)
	}
}
