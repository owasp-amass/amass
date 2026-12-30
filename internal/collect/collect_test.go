// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

func TestConfigureNarrowsScope(t *testing.T) {
	cfg := config.NewConfig()
	cfg.Scope.Ports = []int{22, 443, 8443}
	cfg.ProvidedNames = []string{"other.example"}
	plan := NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}, Active)
	cfg.Scope.Domains, cfg.Scope.Blacklist = []string{"example.net"}, []string{"payroll.example.org"}
	if _, err := Configure(cfg, plan); err != nil {
		t.Fatal(err)
	}
	// the names never to be investigated are, whatever is enumerated
	if !slices.Equal(cfg.Scope.Blacklist, []string{"payroll.example.org"}) {
		t.Errorf("the blacklist is %v", cfg.Scope.Blacklist)
	}
	// Active mode alone must NOT turn on brute forcing or alterations.
	if !cfg.Active || cfg.BruteForcing || cfg.Alterations || cfg.Passive || cfg.Widens() ||
		len(cfg.ProvidedNames) != 0 || len(cfg.Scope.Domains) != 1 || len(cfg.Scope.Ports) != 3 {
		t.Errorf("active config = %+v scope %+v", cfg, cfg.Scope)
	}

	// Brute forcing and alterations turn on only when the plan requested them.
	cfg = config.NewConfig()
	brute := NewPlanWith(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}, Active,
		Options{BruteForce: true, Alterations: true})
	if _, err := Configure(cfg, brute); err != nil {
		t.Fatal(err)
	}
	if !cfg.BruteForcing || !cfg.Alterations {
		t.Errorf("requested brute/alts not applied: %+v", cfg)
	}
	if !slices.Contains(brute.Methods, "dns-brute-force") || !slices.Contains(brute.Methods, "name-alterations") {
		t.Errorf("requested brute/alts not in methods: %+v", brute.Methods)
	}
	// A passive plan can never brute force, even if asked.
	passiveBrute := NewPlanWith(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}, Passive,
		Options{BruteForce: true})
	if passiveBrute.BruteForce || slices.Contains(passiveBrute.Methods, "dns-brute-force") {
		t.Errorf("passive plan must not brute force: %+v", passiveBrute)
	}

	cfg = config.NewConfig()
	cfg.Scope.Ports = []int{22}
	plan = NewPlan(graph.AssetSelector{Type: "Netblock", Field: "cidr", Value: "8.8.8.0/24"}, Passive)
	asset, err := Configure(cfg, plan)
	if err != nil || asset == nil || cfg.Active || !cfg.Passive || len(cfg.Scope.CIDRs) != 1 ||
		len(cfg.Scope.Ports) != len(config.DefaultPorts) {
		t.Errorf("passive config = %+v, %v", cfg.Scope, err)
	}

	tampered := plan
	tampered.ScopeValue = "1.1.1.0/24"
	if _, err := Configure(config.NewConfig(), tampered); err == nil {
		t.Error("a plan whose scope does not match its ID was configured")
	}
}

func TestManagerRunsFinishAndStop(t *testing.T) {
	f := newFake()
	journal := filepath.Join(t.TempDir(), "runs.jsonl")
	m := newManager(f, journal)
	defer m.Close()
	ctx := context.Background()

	a := NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "a.example"}, Passive)
	run, err := m.Start(ctx, a, "tester")
	if err != nil || run.State != StateRunning || len(f.seeded) != 1 {
		t.Fatalf("start = %+v, %v", run, err)
	}
	if _, err := m.Start(ctx, a, "tester"); err == nil {
		t.Error("the same scope was started twice")
	}
	if run.Job != run.ID {
		t.Errorf("the run's job = %q", run.Job)
	}
	if ws, err := m.Workers(ctx, run.ID); err != nil || len(ws) != 1 || ws[0].Done != 5 {
		t.Errorf("a running run's workers = %+v, %v", ws, err)
	}

	f.progress(run.ID, 10, 10)
	done := waitState(t, m, run.ID, StateFinished)
	if done.Completed != 10 || done.EndedAt.IsZero() {
		t.Errorf("finished run = %+v", done)
	}
	if ws, err := m.Workers(ctx, run.ID); err != nil || ws != nil {
		t.Errorf("a finished run's workers = %+v, %v", ws, err)
	}

	b := NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "b.example"}, Active)
	run, err = m.Start(ctx, b, "tester")
	if err != nil {
		t.Fatal(err)
	}

	f.progress(run.ID, 1, 50)
	if stopped, err := m.Stop(ctx, run.ID); err != nil || stopped.State != StateStopped {
		t.Errorf("stop = %+v, %v", stopped, err)
	}
	if got := f.ended(2); len(got) != 2 {
		t.Errorf("terminated = %v", got)
	}

	// A new manager reads the journal.
	again := newManager(f, journal)
	defer again.Close()
	if runs := again.Runs(); len(runs) != 2 || runs[0].State != StateStopped || runs[1].State != StateFinished {
		t.Errorf("journal runs = %+v", runs)
	}
}

func TestManagerLimitsTimeoutsAndResume(t *testing.T) {
	f := newFake()
	journal := filepath.Join(t.TempDir(), "runs.jsonl")
	m := newManager(f, journal)
	m.IdleTimeout = 20 * time.Millisecond
	ctx := context.Background()

	run, err := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "AutonomousSystem", Field: "number", Value: "64500"},
		Passive), "")
	if err != nil {
		t.Fatal(err)
	}
	// any number of runs may run at once, but one scope only once
	other, err := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "c.example"},
		Passive), "")
	if err != nil {
		t.Errorf("a second run was refused: %v", err)
	}
	if _, err := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "AutonomousSystem", Field: "number", Value: "64500"},
		Passive), ""); err == nil {
		t.Error("a scope already being collected was started again")
	}

	waitState(t, m, run.ID, StateTimedOut)
	waitState(t, m, other.ID, StateTimedOut)
	m.Close()

	// A run recorded as running is resumed when the engine still has it and
	// marked lost when it does not.
	f2 := newFake()
	m2 := newManager(f2, journal)
	live, _ := m2.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "d.example"}, Passive), "")
	m2.Close()
	f2.mu.Lock()
	delete(f2.sessions, uuid.MustParse(live.ID))
	f2.mu.Unlock()
	m3 := newManager(f2, journal)
	defer m3.Close()
	if err := m3.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := m3.Get(live.ID); r.State != StateLost {
		t.Errorf("a vanished session = %+v", r)
	}

	f2.seedErr = errors.New("boom")
	m4 := newManager(f2, "")
	defer m4.Close()
	if _, err := m4.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "e.example"},
		Passive), ""); err == nil || len(f2.sessions) != 0 {
		t.Errorf("a failed seed left a session: %v %v", err, f2.sessions)
	}
}

// When the engine cannot list its sessions at resume (it is still starting),
// recorded runs are supervised anyway: one whose session is gone ends failed
// instead of staying "running" forever, and one the engine still has goes on.
func TestResumeSupervisesRunsWhenTheEngineCannotList(t *testing.T) {
	f := newFake()
	journal := filepath.Join(t.TempDir(), "runs.jsonl")
	ctx := context.Background()

	m := newManager(f, journal)
	gone, _ := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "gone.example"},
		Passive), "")
	kept, _ := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "kept.example"},
		Passive), "")
	m.Close()

	f.mu.Lock()
	delete(f.sessions, uuid.MustParse(gone.ID))
	f.listErr = errors.New("engine starting")
	f.mu.Unlock()

	m2 := newManager(f, journal)
	defer m2.Close()
	if err := m2.Resume(ctx); err == nil {
		t.Error("an unreadable session list was not reported")
	}

	if r := waitState(t, m2, gone.ID, StateFailed); r.Error == "" {
		t.Errorf("the failed run gives no reason: %+v", r)
	}
	f.progress(kept.ID, 3, 3)
	waitState(t, m2, kept.ID, StateFinished)
}

// A run whose session the engine no longer lists (the engine was restarted)
// is marked lost at the next poll instead of after the error budget, so its
// scope can be collected again at once.
func TestPollMarksVanishedSessionLost(t *testing.T) {
	f := newFake()
	m := newManager(f, "")
	m.PollInterval = 5 * time.Millisecond
	defer m.Close()

	run, err := m.Start(context.Background(),
		NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "f.example"}, Passive), "")
	if err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	delete(f.sessions, uuid.MustParse(run.ID))
	f.mu.Unlock()

	if r := waitState(t, m, run.ID, StateLost); r.Error == "" {
		t.Errorf("lost run without a reason: %+v", r)
	}
	if _, err := m.Start(context.Background(),
		NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "f.example"}, Passive), ""); err != nil {
		t.Errorf("the scope stayed blocked: %v", err)
	}
}

// A second run the engine hands the session of a run already going is
// refused, and the engine's extra client count given back.
func TestStartKeepsTheRunHoldingTheSession(t *testing.T) {
	f := newFake()
	m := newManager(f, filepath.Join(t.TempDir(), "runs.jsonl"))
	defer m.Close()
	ctx := context.Background()

	run, err := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "a.example"},
		Passive), "tester")
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.reuse = uuid.MustParse(run.ID)
	f.mu.Unlock()

	again, err := m.Start(ctx, NewPlan(graph.AssetSelector{Type: "FQDN", Field: "name", Value: "a.example"},
		Active), "tester")
	if err == nil || again.ID != run.ID {
		t.Fatalf("Start = %+v, %v; want the running run and an error", again, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// the fake ends a session on its first terminate, after which the run's
	// watcher ends it as well, so either count is right and only the run's
	// plan is checked
	if len(f.terminated) == 0 || f.terminated[0] != f.reuse {
		t.Errorf("terminated = %v; want the extra client count given back", f.terminated)
	}
	if r, _ := m.Get(run.ID); r.Plan.Mode != Passive {
		t.Errorf("the first run was replaced: %+v", r)
	}
}

// A plan with more domain targets puts each in the scope, whatever order the
// configuration keeps its domains in.
func TestConfigureSeveralDomains(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "example.org"}
	also := []graph.AssetSelector{
		{Type: "FQDN", Field: "name", Value: "example.com"},
		{Type: "FQDN", Field: "name", Value: "example.net"},
		{Type: "FQDN", Field: "name", Value: "example.info"},
		{Type: "FQDN", Field: "name", Value: "example.biz"},
	}
	plan := NewPlanWith(sel, Passive, Options{Also: also, Expand: true})
	if !plan.Approvable() {
		t.Fatalf("plan = %+v", plan)
	}
	// the configuration's domain list comes back in no fixed order, so one
	// pass can succeed by chance
	for range 20 {
		cfg := config.NewConfig()
		assets, err := configure(cfg, plan)
		if err != nil {
			t.Fatal(err)
		}
		if len(assets) != 5 || len(cfg.Scope.Domains) != 5 {
			t.Fatalf("assets %d, scope %v", len(assets), cfg.Scope.Domains)
		}
		for _, d := range []string{"example.org", "example.com", "example.net", "example.info", "example.biz"} {
			if !slices.Contains(cfg.Scope.Domains, d) {
				t.Fatalf("%s is not in the scope %v", d, cfg.Scope.Domains)
			}
		}
	}
}

// A plan that names a saved configuration runs with it, and is another
// plan than one without.
func TestManagerRunsWithASavedConfiguration(t *testing.T) {
	sel := graph.AssetSelector{Type: "FQDN", Field: "name", Value: "a.example"}
	plan := NewPlanWith(sel, Passive, Options{ConfigFile: "quiet.yaml"})
	if plan.ID == NewPlan(sel, Passive).ID || !strings.Contains(plan.Summary(), "quiet.yaml") {
		t.Errorf("the plan does not name the configuration: %+v", plan)
	}

	m := newManager(newFake(), filepath.Join(t.TempDir(), "runs.jsonl"))
	defer m.Close()
	if _, err := m.Start(context.Background(), plan, "tester"); err == nil {
		t.Error("a configuration was used that the server does not have")
	}
	var asked string
	m.ConfigFile = func(name string) (*config.Config, error) {
		asked = name
		return config.NewConfig(), nil
	}
	if _, err := m.Start(context.Background(), plan, "tester"); err != nil || asked != "quiet.yaml" {
		t.Errorf("started with %q, %v", asked, err)
	}
}
