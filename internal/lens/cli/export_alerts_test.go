// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeAlerter takes alerts as a destination would: it fails after
// failAfter findings when that is set, and resolves when it may.
type fakeAlerter struct {
	sent, resolved []string
	failAfter      int
	resolves       bool
}

func (f *fakeAlerter) Send(_ context.Context, _ string, items []alert.Item) (int, error) {
	for i, it := range items {
		if f.failAfter > 0 && i == f.failAfter {
			return i, errors.New("the channel is gone")
		}
		f.sent = append(f.sent, it.Fingerprint)
	}
	return len(items), nil
}

func (f *fakeAlerter) Resolve(_ context.Context, _ string, prints []string) (int, error) {
	if !f.resolves {
		return 0, nil
	}
	f.resolved = append(f.resolved, prints...)
	return len(prints), nil
}

func alertItems(n int) ([]alert.Item, map[string]bool) {
	findings := make([]export.Finding, n)
	for i := range findings {
		findings[i] = export.Finding{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet",
			Severity: "high", Asset: "h" + strings.Repeat("x", i) + ".acme.example", AssetType: "FQDN"}
	}
	items, all, _ := alert.Items("FQDN", "acme.example", findings, "")
	return items, all
}

// A run without -apply says what it would send and sends and remembers
// nothing; with it, what is new is sent once and remembered, a run cut
// short does not repeat itself, at most a hundred go in one run, and what
// is gone is forgotten, or resolved where the destination can.
func TestAlertRun(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "alerts.json")
	items, all := alertItems(3)
	var out, errout bytes.Buffer
	d := delivery{to: "slack", out: &out, errout: &errout}
	run := func(to *fakeAlerter, apply bool, items []alert.Item, all map[string]bool, partial string) error {
		t.Helper()
		out.Reset()
		errout.Reset()
		memory, err := alert.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r := alertRun{subject: "acme.example", subjectType: "FQDN", at: time.Now(), items: items, all: all,
			partial: partial, memory: memory, apply: apply}
		if to != nil {
			r.to = to
		}
		return r.announce(ctx, d)
	}

	to := &fakeAlerter{}
	if err := run(nil, false, items, all, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Would send 3 new findings for acme.example to slack") ||
		!strings.Contains(out.String(), "high   Remote access open to the Internet: h.acme.example") ||
		!strings.Contains(out.String(), "add -apply to send") {
		t.Errorf("the preview: %s", out.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a preview remembered something")
	}

	if err := run(to, true, items, all, ""); err != nil || len(to.sent) != 3 ||
		!strings.Contains(out.String(), "Sent 3 new findings for acme.example to slack") {
		t.Errorf("the first run: %d sent, %v: %s", len(to.sent), err, out.String())
	}
	if err := run(to, true, items, all, ""); err != nil || len(to.sent) != 3 ||
		!strings.Contains(out.String(), "Nothing new for acme.example since slack was last told") {
		t.Errorf("the second run: %d sent, %v: %s", len(to.sent), err, out.String())
	}

	// one finding is gone and one is new; a lens that did not finish
	// takes nothing to be gone
	more, moreAll := alertItems(4)
	delete(moreAll, more[0].Fingerprint)
	if err := run(to, true, more[1:], moreAll, "exposure"); err != nil || len(to.sent) != 4 ||
		!strings.Contains(errout.String(), "The exposure lens did not finish") || strings.Contains(out.String(), "gone") {
		t.Errorf("a partial run: %d sent, %v: %s%s", len(to.sent), err, out.String(), errout.String())
	}
	if err := run(to, true, more[1:], moreAll, ""); err != nil || len(to.sent) != 4 ||
		!strings.Contains(out.String(), "1 sent before are gone and were forgotten") {
		t.Errorf("a finding gone: %v: %s", err, out.String())
	}
	// it comes back, and is said again; a destination that resolves is
	// told what is gone
	_, everyOne := alertItems(4)
	if err := run(to, true, more, everyOne, ""); err != nil || len(to.sent) != 5 {
		t.Errorf("a finding that came back: %d sent, %v", len(to.sent), err)
	}
	to.resolves = true
	if err := run(to, true, more[1:], moreAll, ""); err != nil || len(to.resolved) != 1 || len(to.sent) != 5 ||
		to.resolved[0] != more[0].Fingerprint || !strings.Contains(out.String(), "Resolved 1 that are gone") ||
		strings.Contains(out.String(), "Sent 0") {
		t.Errorf("a destination that resolves: %v, %v: %s", to.resolved, err, out.String())
	}

	// a run cut short remembers what went, and the next sends the rest
	path = filepath.Join(t.TempDir(), "alerts.json")
	many, manyAll := alertItems(104)
	cut := &fakeAlerter{failAfter: 40}
	if err := run(cut, true, many, manyAll, ""); err == nil || len(cut.sent) != 40 {
		t.Errorf("a run cut short: %d sent, %v", len(cut.sent), err)
	}
	cut.failAfter = 0
	if err := run(cut, true, many, manyAll, ""); err != nil || len(cut.sent) != 104 {
		t.Errorf("the run after: %d sent, %v: %s", len(cut.sent), err, out.String())
	}
	fresh := &fakeAlerter{}
	path = filepath.Join(t.TempDir(), "alerts.json")
	if err := run(fresh, true, many, manyAll, ""); err != nil || len(fresh.sent) != 100 ||
		!strings.Contains(out.String(), "4 more wait for the next run") {
		t.Errorf("more than one run sends: %d sent, %v: %s", len(fresh.sent), err, out.String())
	}
	seen := map[string]bool{}
	for _, fp := range append(cut.sent, fresh.sent...) {
		seen[fp] = true
	}
	if len(seen) != 104 {
		t.Errorf("%d different findings were sent of 104", len(seen))
	}
}

// amass export alerts reads a stored domain's findings and, without
// -apply, only says what it would send.
func TestExportAlerts(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	var out, errout bytes.Buffer
	d := delivery{to: "teams", out: &out, errout: &errout}
	req := exportRequest{operation: "export-alerts", minSeverity: "info",
		memory: filepath.Join(t.TempDir(), "state", "alerts.json")}
	if err := exportAlerts(context.Background(), g, catalog, g.Assets["owasp.org"], req, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "new findings for owasp.org to teams") ||
		!strings.Contains(out.String(), "add -apply to send") || strings.Contains(out.String(), "Shared Person") {
		t.Errorf("the preview: %s", out.String())
	}
	if _, err := os.Stat(req.memory); err == nil {
		t.Error("a preview remembered something")
	}
	req.minSeverity = "urgent"
	if err := exportAlerts(context.Background(), g, catalog, g.Assets["owasp.org"], req, d); err == nil {
		t.Error("a severity that is not one was accepted")
	}
	if got := alertMemoryPath(filepath.Join("data", "review.jsonl")); got != filepath.Join("data", "alerts.json") {
		t.Errorf("the memory is kept at %s", got)
	}
}

// A request for alerts needs somewhere to send them and writes no file;
// a chat channel and PagerDuty take nothing but alerts.
func TestExportAlertsRequest(t *testing.T) {
	alerts := func(to string, req exportRequest) error {
		req.operation = "export-alerts"
		return req.check(delivery{to: to, format: export.FormatJSONL})
	}
	for name, err := range map[string]error{
		"alerts to nowhere":          alerts("", exportRequest{}),
		"alerts to a SIEM":           alerts("splunk", exportRequest{}),
		"alerts to a CMDB":           alerts("servicenow", exportRequest{}),
		"alerts of no such floor":    alerts("slack", exportRequest{minSeverity: "urgent"}),
		"alerts with a mark":         alerts("slack", exportRequest{tlp: "red"}),
		"alerts written to a file":   exportRequest{operation: "export-alerts"}.check(delivery{to: "slack", path: "x"}),
		"findings to a channel":      exportRequest{operation: "export-findings"}.check(delivery{to: "slack", format: export.FormatJSONL}),
		"a bundle to PagerDuty":      exportRequest{operation: "export-stix"}.check(delivery{to: "pagerduty", format: "json"}),
		"findings above a severity":  exportRequest{operation: "export-findings", minSeverity: "high"}.check(delivery{format: export.FormatJSONL}),
		"findings applied":           exportRequest{operation: "export-findings", apply: true}.check(delivery{format: export.FormatJSONL}),
		"alerts to Slack and a SIEM": alerts("slack,splunk", exportRequest{}),
		"findings to two channels":   exportRequest{operation: "export-findings"}.check(delivery{to: "slack,teams", format: export.FormatJSONL}),
		"findings of some kinds":     exportRequest{operation: "export-findings", kinds: []string{"remote_access"}}.check(delivery{format: export.FormatJSONL}),
		"proposals of some kinds":    alerts("slack", exportRequest{proposals: true, kinds: []string{"remote_access"}}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"alerts to Slack":            alerts("slack", exportRequest{}),
		"alerts to Teams, applied":   alerts("teams", exportRequest{apply: true}),
		"alerts to PagerDuty, lower": alerts("PagerDuty", exportRequest{minSeverity: "Medium"}),
		"alerts to two, applied":     alerts("slack, PagerDuty", exportRequest{apply: true}),
		"alerts of some kinds":       alerts("slack", exportRequest{kinds: splitKinds(" Declared_Subprocessor, ,remote_access")}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// A destination is made only for a run that sends, from its settings and
// its secret in the store or the environment; a channel's webhook is
// never a setting.
func TestNewAlerter(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	for name, want := range map[string]string{"slack": "amass secrets set -set export Slack secret",
		"teams": "amass secrets set -set export Teams secret", "pagerduty": "amass secrets set -set export PagerDuty apikey"} {
		if _, err := newAlerter(name, cfg, nil, none, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s with no secret: %v", name, err)
		}
	}
	environ := []string{"AMASS_SECRET_SLACK_SECRET=https://hooks.acme.example/services/s3cret",
		"AMASS_SECRET_TEAMS_SECRET=https://teams.acme.example/workflows/s3cret", "AMASS_SECRET_PAGERDUTY_APIKEY=k",
		"AMASS_SECRET_WEBHOOK_SECRET=https://soar.acme.example/webhook/s3cret",
		"AMASS_SECRET_WEBHOOK_APIKEY=a-signing-key-of-length", "AMASS_SECRET_SOAR_APIKEY=t0ken"}
	// Splunk SOAR needs to know where the instance is
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"soar": map[string]interface{}{"url": "https://soar.acme.example"},
	}
	for _, name := range alertNames() {
		if a, err := newAlerter(name, cfg, nil, none, environ); err != nil || a == nil {
			t.Errorf("%s with its secret: %v", name, err)
		}
	}
	if _, err := newAlerter("webhook", cfg, nil, none, environ[:4]); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export Webhook apikey") {
		t.Errorf("a webhook with no signing key: %v", err)
	}
	if strings.Join(alertNames(), " ") != "pagerduty slack soar teams webhook" || knownAlert("splunk") {
		t.Errorf("where alerts go: %v", alertNames())
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"slack":     map[string]interface{}{"url": "https://hooks.acme.example/services/s3cret"},
		"pagerduty": map[string]interface{}{"resolve": "true", "index": "x"},
	}
	if _, err := newAlerter("slack", cfg, nil, none, environ); err == nil ||
		!strings.Contains(err.Error(), "options.export.slack takes no settings") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a webhook in the configuration: %v", err)
	}
	if _, err := newAlerter("pagerduty", cfg, nil, none, environ); err == nil ||
		!strings.Contains(err.Error(), "options.export.pagerduty accepts") {
		t.Errorf("a setting PagerDuty does not have: %v", err)
	}

	// what a request sends to is made for a run that sends, and no other
	cfg = config.NewConfig()
	for _, c := range []struct {
		operation, to string
		apply, made   bool
	}{
		{"export-alerts", "slack", true, true},
		{"export-alerts", "PagerDuty", true, true},
		{"export-alerts", "slack", false, false},
		{"export-alerts", "splunk", true, false},
		{"export-findings", "slack", false, false},
	} {
		req, d := exportRequest{operation: c.operation, apply: c.apply}, delivery{to: c.to, format: export.FormatJSONL}
		if err := connectExport(&req, &d, cfg, nil, none, environ); err != nil {
			t.Errorf("%s -to %q: %v", c.operation, c.to, err)
			continue
		}
		if (req.alerter != nil) != c.made || d.send != nil {
			t.Errorf("%s -to %q, -apply %v: an alerter %v, a sender %v", c.operation, c.to, c.apply, req.alerter != nil,
				d.send != nil)
		}
	}
	// several are each made, before any is sent to
	req, d := exportRequest{operation: "export-alerts", apply: true}, delivery{to: "Slack, pagerduty,slack",
		format: export.FormatJSONL}
	if err := connectExport(&req, &d, cfg, nil, none, environ); err != nil || len(req.alerters) != 2 ||
		req.alerters["slack"] == nil || req.alerters["pagerduty"] == nil || d.to != "slack,pagerduty" {
		t.Errorf("-to slack,pagerduty: %v, %d made, -to %q", err, len(req.alerters), d.to)
	}
	// one without its secret makes none of them usable
	req, d = exportRequest{operation: "export-alerts", apply: true}, delivery{to: "slack,teams", format: export.FormatJSONL}
	if err := connectExport(&req, &d, cfg, nil, none, environ[:1]); err == nil ||
		!strings.Contains(err.Error(), "Teams secret") {
		t.Errorf("-to slack,teams with no Teams secret: %v", err)
	}
}

// -to names one destination of alerts or several, separated by commas,
// each once; a name that is not one makes none of them destinations.
func TestAlertTargets(t *testing.T) {
	for to, want := range map[string]string{"slack": "slack", " Slack , pagerduty,slack": "slack,pagerduty",
		"teams,PagerDuty": "teams,pagerduty"} {
		got, ok := alertTargets(to)
		if !ok || strings.Join(got, ",") != want {
			t.Errorf("%q: %v, %v", to, got, ok)
		}
	}
	for _, to := range []string{"", ",", "slack,", "slack,splunk", "jira"} {
		if _, ok := alertTargets(to); ok || knownAlerts(to) {
			t.Errorf("%q names destinations of alerts", to)
		}
	}
}

// amass export alerts tells each destination -to names on its own: each
// is sent what it was not told of, and remembered apart, and one that
// fails does not stop the others.
func TestExportAlertsToSeveral(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	slackTo, pager := &fakeAlerter{}, &fakeAlerter{}
	req := exportRequest{operation: "export-alerts", minSeverity: "info", apply: true,
		memory:   filepath.Join(t.TempDir(), "state", "alerts.json"),
		alerters: map[string]alerter{"slack": slackTo, "pagerduty": pager}}
	run := func() (string, error) {
		var out, errout bytes.Buffer
		err := exportAlerts(context.Background(), g, catalog, g.Assets["owasp.org"], req,
			delivery{to: "slack,pagerduty", out: &out, errout: &errout})
		return out.String(), err
	}
	said, err := run()
	if err != nil || len(slackTo.sent) == 0 || strings.Join(slackTo.sent, " ") != strings.Join(pager.sent, " ") ||
		!strings.Contains(said, "to slack") || !strings.Contains(said, "to pagerduty") {
		t.Fatalf("both told: %v, slack %d, pagerduty %d, said %q", err, len(slackTo.sent), len(pager.sent), said)
	}
	sent := len(slackTo.sent)
	if _, err := run(); err != nil || len(slackTo.sent) != sent || len(pager.sent) != sent {
		t.Errorf("told again: %v, slack %d, pagerduty %d", err, len(slackTo.sent), len(pager.sent))
	}
	// with nothing remembered, one that fails does not keep the findings
	// from the other
	teamsTo := &fakeAlerter{}
	req.alerters = map[string]alerter{"slack": &fakeAlerter{failAfter: 1}, "teams": teamsTo}
	req.memory = filepath.Join(t.TempDir(), "alerts.json")
	var out bytes.Buffer
	err = exportAlerts(context.Background(), g, catalog, g.Assets["owasp.org"], req,
		delivery{to: "slack,teams", out: &out, errout: &out})
	if err == nil || !strings.Contains(err.Error(), "slack:") || len(teamsTo.sent) != sent {
		t.Errorf("one that fails: %v, teams %d of %d", err, len(teamsTo.sent), sent)
	}
}

func TestSplitKinds(t *testing.T) {
	if got := splitKinds(" Declared_Subprocessor, ,remote_access"); !slices.Equal(got,
		[]string{"declared_subprocessor", "remote_access"}) {
		t.Errorf("kinds = %v", got)
	}
	if splitKinds(" , ") != nil {
		t.Error("an empty list named kinds")
	}
}
