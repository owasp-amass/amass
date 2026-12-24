// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/asset-db/repository"
)

// runOrder are the exports amass export run delivers, in the order it
// delivers them: the records and documents first, then the tickets, and
// what tells people last, so that an alert can point at a ticket made.
var runOrder = []string{"findings", "changes", "inventory", "stix", "misp", "sarif", "sysreptor", "faraday",
	"tickets", "alerts"}

// runSays are what a preview says each export that sends at once would
// have sent: records, or the one document it writes.
var runSays = map[string]string{"findings": "", "changes": "", "inventory": "", "stix": "the STIX bundle",
	"misp": "the MISP event", "sarif": "the SARIF log"}

// runStep is one delivery: an export to a destination (alerts to several).
type runStep struct {
	export, to string
}

func (s runStep) String() string { return s.export + " to " + s.to }

// runSteps are the deliveries options.export.run names, in runOrder.
func runSteps(cfg *config.Config) ([]runStep, error) {
	plan, err := cfg.ExportRun()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range runOrder {
		known[name] = true
	}
	var unknown []string
	for name := range plan {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("options.export.run names %s: amass export run delivers %s",
			strings.Join(unknown, ", "), strings.Join(runOrder, ", "))
	}
	var steps []runStep
	for _, name := range runOrder {
		to := plan[name]
		if len(to) == 0 {
			continue
		}
		// alerts go to several destinations at once, each remembered apart
		if name == "alerts" {
			steps = append(steps, runStep{export: name, to: strings.Join(to, ",")})
			continue
		}
		for _, t := range to {
			steps = append(steps, runStep{export: name, to: t})
		}
	}
	if len(steps) == 0 {
		return nil, errors.New("options.export.run names nothing to deliver; name each export and where it goes, " +
			"such as run: {alerts: [slack], tickets: [jira], findings: [splunk]}")
	}
	return steps, nil
}

// previews reports whether a step shows what it would do by itself when
// it is not applied: alerts, tickets, the findings for a report tool and
// the inventory put into a system of record. The rest send as soon as
// they run, so a preview of them runs them without sending.
func (s runStep) previews() bool {
	switch s.export {
	case "alerts", "tickets", "sysreptor", "faraday":
		return true
	case "inventory":
		return knownSystem(s.to)
	}
	return false
}

// exportRunner runs amass export run's deliveries for one subject.
type exportRunner struct {
	cfg     *config.Config
	repo    repository.Repository
	lookup  func(string) (string, bool)
	environ []string
	// base is the request every delivery starts from: the subject, the
	// limits, -since, -min-severity, the alert memory and -apply
	base        exportRequest
	out, errout io.Writer
	// onPage leaves out how the command is run again to deliver
	onPage bool
	// run runs one export; tests replace it
	run func(ctx context.Context, req exportRequest, d delivery) error
}

// runAll does each delivery options.export.run names, one after another.
// A delivery that fails is said and the rest are done; the run then fails,
// naming each that did. Without -apply nothing is sent anywhere: what
// each would do is shown.
func (r *exportRunner) runAll(ctx context.Context) error {
	steps, err := runSteps(r.cfg)
	if err != nil {
		return err
	}
	if !r.base.apply && !r.onPage {
		_, _ = fmt.Fprintln(r.out, "A preview: nothing is sent. Run again with -apply to deliver.")
	}
	var failed []string
	for i, s := range steps {
		_, _ = fmt.Fprintf(r.out, "\n== %d of %d: %s\n", i+1, len(steps), s)
		if err := r.step(ctx, s); err != nil {
			_, _ = fmt.Fprintf(r.out, "Failed: %v\n", err)
			failed = append(failed, s.String()+": "+err.Error())
		}
	}
	done := "previewed"
	if r.base.apply {
		done = "done"
	}
	_, _ = fmt.Fprintf(r.out, "\n%d of %d deliveries %s.\n", len(steps)-len(failed), len(steps), done)
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d deliveries failed: %s", len(failed), len(steps), strings.Join(failed, "; "))
	}
	return nil
}

// step does one delivery: its destination is made from the configuration
// and the stored secrets, as the export alone makes it, so that a preview
// also finds a destination that is not set up.
func (r *exportRunner) step(ctx context.Context, s runStep) error {
	req := r.base
	req.operation = "export-" + s.export
	switch s.export {
	case "alerts", "tickets", "sysreptor", "faraday":
	default:
		// the least severe finding is for those that tell people of findings
		req.minSeverity = ""
	}
	if s.export != "alerts" {
		// the kinds named are only what alerts tell of
		req.kinds = nil
	}
	d := delivery{format: export.FormatJSONL, to: s.to, out: r.out, errout: r.errout}
	if err := connectExport(&req, &d, r.cfg, r.repo, r.lookup, r.environ); err != nil {
		return err
	}
	if r.base.apply || s.previews() {
		return r.run(ctx, req, d)
	}
	// a preview of one that sends at once: it is written where nothing
	// reads it, and what it would have sent is counted
	to := d.to
	d.send, d.to, req.push, req.report, req.misp = nil, "", nil, nil, nil
	var counted lineCounter
	d.out = &counted
	if err := r.run(ctx, req, d); err != nil {
		return err
	}
	if what := runSays[s.export]; what != "" {
		_, err := fmt.Fprintf(r.out, "Would send %s (%d bytes) to %s\n", what, counted.bytes, to)
		return err
	}
	_, err := fmt.Fprintf(r.out, "Would send %d %s to %s\n", counted.lines, plural(counted.lines, "record",
		"records"), to)
	return err
}

// lineCounter counts what is written to it: its bytes and its lines.
type lineCounter struct {
	bytes, lines int
}

func (c *lineCounter) Write(p []byte) (int, error) {
	c.bytes += len(p)
	c.lines += bytes.Count(p, []byte{'\n'})
	return len(p), nil
}
