// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	oam "github.com/owasp-amass/open-asset-model"
)

// How amass export run -watch follows the enumerations: it looks at the
// runs every watchEvery, at those started in the last watchLookback (an
// enumeration that runs longer is not delivered for), at most watchLimit
// of them, and keeps its place in watchStateFile beside the review
// journal.
const (
	watchLookback  = 30 * 24 * time.Hour
	watchLimit     = 500
	watchStateFile = "export-run.json"
)

// watchEvery is how often the runs are looked at; tests shorten it.
var watchEvery = time.Minute

// watchExports runs amass export run -watch: it keeps running until it is
// stopped, and does the deliveries options.export.run names for each
// domain of every enumeration that finishes. Each domain's deliveries
// have the run's -timeout.
func watchExports(cfg *config.Config, runs graph.RunReader, j *review.Journal, r *exportRunner, journal string,
	timeout time.Duration, subjectGiven bool) error {
	if subjectGiven {
		return errors.New("amass export run -watch delivers for the domains of each enumeration that finishes: " +
			"-d and -org are for a run of their own")
	}
	if _, err := runSteps(cfg); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := runs.CollectionRuns(ctx, time.Now(), 1); errors.Is(err, graph.ErrUnsupported) {
		return errors.New("this database does not record enumerations as collection runs, so none can be watched")
	}
	w := &runWatcher{runs: runs, path: watchStatePath(journal), every: watchEvery, now: time.Now, out: r.out,
		deliver: func(ctx context.Context, domain string) error {
			one := *r
			one.base.domain, one.base.org = domain, ""
			dctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			// what the journal admitted is read again for each, since it
			// changes while the watcher runs
			return one.runAll(lens.WithUnvetted(lens.WithAdmitted(dctx, j.AdmittedDomains()), j.UnvettedDomains()))
		}}
	return w.watch(ctx)
}

// watchStatePath is where the watcher keeps its place: beside the review
// journal, in the output directory.
func watchStatePath(journal string) string {
	return filepath.Join(filepath.Dir(journal), watchStateFile)
}

// watchState is the watcher's place: the end of the last run delivered
// for, and the runs that ended at that moment, so that a run is never
// delivered for twice and none that ends later is skipped.
type watchState struct {
	Mark   time.Time `json:"mark"`
	AtMark []string  `json:"at_mark,omitempty"`
}

// runWatcher delivers for each domain of every enumeration that finishes.
type runWatcher struct {
	runs  graph.RunReader
	path  string
	every time.Duration
	now   func() time.Time
	// deliver does the deliveries for one domain; it says what it did
	deliver func(ctx context.Context, domain string) error
	out     io.Writer
}

// loadState reads the watcher's place. The first time, there is none: the
// place is now, so that only the runs that end from now on are delivered
// for, and it is kept at once.
func (w *runWatcher) loadState() (watchState, error) {
	var st watchState
	data, err := os.ReadFile(w.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		st.Mark = w.now().UTC()
		return st, w.saveState(st)
	case err != nil:
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("%s: %w", w.path, err)
	}
	return st, nil
}

// saveState keeps the watcher's place, through a temporary file, so that
// a stop while it is written leaves the last place whole.
func (w *runWatcher) saveState(st watchState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := w.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, w.path)
}

// watch looks at the runs until ctx ends. What a look fails at is said,
// and the next look tries again.
func (w *runWatcher) watch(ctx context.Context) error {
	st, err := w.loadState()
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w.out, "Watching for enumerations that finish after %s; every %s.\n",
		st.Mark.Format(time.RFC3339), w.every)
	for {
		if err := w.poll(ctx, &st); err != nil && ctx.Err() == nil {
			_, _ = fmt.Fprintf(w.out, "The runs could not be read: %v\n", err)
		}
		select {
		case <-ctx.Done():
			_, _ = fmt.Fprintln(w.out, "Stopped watching.")
			return nil
		case <-time.After(w.every):
		}
	}
}

// poll delivers for each run that finished since the place kept, oldest
// first, and moves the place past each as it goes. A run whose deliveries
// failed is not tried again: what failed was said, and a second try would
// send again what went.
func (w *runWatcher) poll(ctx context.Context, st *watchState) error {
	runs, err := w.runs.CollectionRuns(ctx, w.now().Add(-watchLookback), watchLimit)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, id := range st.AtMark {
		done[id] = true
	}
	var ended []graph.CollectionRun
	for _, r := range runs {
		if r.Tool != "amass" || r.Status != graph.RunFinished || r.FinishedAt.IsZero() {
			continue
		}
		if r.FinishedAt.Before(st.Mark) || (r.FinishedAt.Equal(st.Mark) && done[r.ID]) {
			continue
		}
		ended = append(ended, r)
	}
	sort.Slice(ended, func(i, j int) bool {
		if !ended[i].FinishedAt.Equal(ended[j].FinishedAt) {
			return ended[i].FinishedAt.Before(ended[j].FinishedAt)
		}
		return ended[i].ID < ended[j].ID
	})
	for _, r := range ended {
		if ctx.Err() != nil {
			return nil
		}
		domains := runDomains(r)
		_, _ = fmt.Fprintf(w.out, "\nThe enumeration %s finished at %s: %s.\n", r.ID,
			r.FinishedAt.UTC().Format(time.RFC3339), domainsSaid(domains))
		for _, d := range domains {
			_, _ = fmt.Fprintf(w.out, "\n--- %s\n", d)
			if err := w.deliver(ctx, d); err != nil {
				_, _ = fmt.Fprintf(w.out, "Deliveries for %s: %v\n", d, err)
			}
		}
		if r.FinishedAt.After(st.Mark) {
			st.Mark, st.AtMark = r.FinishedAt.UTC(), nil
		}
		st.AtMark = append(st.AtMark, r.ID)
		if err := w.saveState(*st); err != nil {
			return err
		}
	}
	return nil
}

// runDomains are the domains a run was asked about, each once, in order.
func runDomains(r graph.CollectionRun) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range r.Scope {
		d := strings.ToLower(strings.TrimSpace(t.Key))
		if t.Type != string(oam.FQDN) || d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func domainsSaid(domains []string) string {
	if len(domains) == 0 {
		return "no domain in its scope, so nothing is delivered"
	}
	return "delivering for " + strings.Join(domains, ", ")
}
