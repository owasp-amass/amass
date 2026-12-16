// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// ran is one export a fake run was asked for.
type ran struct {
	operation, to string
	sends         bool
	alerters      int
}

// runConfig names findings to Splunk, changes to Elastic, which is not set
// up, and alerts to Slack and Teams.
func runConfig() *config.Config {
	cfg := config.NewConfig()
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"run": map[string]interface{}{"alerts": []interface{}{"slack", "teams"}, "changes": "elastic",
			"findings": "splunk"},
		"splunk": map[string]interface{}{"url": "https://splunk.acme.example:8088"},
	}
	return cfg
}

func newRunner(cfg *config.Config, apply bool, out *bytes.Buffer, got *[]ran) *exportRunner {
	environ := []string{"AMASS_SECRET_SPLUNK_APIKEY=hec", "AMASS_SECRET_SLACK_SECRET=https://hooks.acme.example/s",
		"AMASS_SECRET_TEAMS_SECRET=https://teams.acme.example/w"}
	none := func(string) (string, bool) { return "", false }
	return &exportRunner{cfg: cfg, lookup: none, environ: environ, out: out, errout: out,
		base: exportRequest{domain: "acme.example", apply: apply, minSeverity: "medium"},
		run: func(_ context.Context, req exportRequest, d delivery) error {
			*got = append(*got, ran{operation: req.operation, to: d.to, sends: d.send != nil,
				alerters: len(req.alerters)})
			if req.minSeverity != "" && req.operation != "export-alerts" {
				return errors.New("-min-severity was given to " + req.operation)
			}
			_, _ = fmt.Fprint(d.out, "{}\n{}\n{}\n")
			return nil
		}}
}

// Without -apply nothing is sent: what sends at once is run where nothing
// reads it and counted, alerts preview themselves, and a delivery that
// cannot be made is named while the rest are done.
func TestExportRunPreview(t *testing.T) {
	var out bytes.Buffer
	var got []ran
	err := newRunner(runConfig(), false, &out, &got).runAll(context.Background())
	said := out.String()
	if err == nil || !strings.Contains(err.Error(), "1 of 3 deliveries failed: changes to elastic") {
		t.Fatalf("err = %v\n%s", err, said)
	}
	if len(got) != 2 || got[0] != (ran{operation: "export-findings"}) ||
		got[1] != (ran{operation: "export-alerts", to: "slack,teams"}) {
		t.Errorf("ran %+v", got)
	}
	for _, want := range []string{"A preview: nothing is sent", "== 1 of 3: findings to splunk",
		"Would send 3 records to splunk", "== 2 of 3: changes to elastic", "Failed:", "== 3 of 3: alerts to slack,teams",
		"2 of 3 deliveries previewed."} {
		if !strings.Contains(said, want) {
			t.Errorf("the run did not say %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, "hec") || strings.Contains(said, "hooks.acme.example") {
		t.Errorf("a secret was said:\n%s", said)
	}
}

// With -apply each delivery sends, and alerts go to every destination
// named.
func TestExportRunApplied(t *testing.T) {
	cfg := runConfig()
	cfg.Options[config.ExportOption].(map[string]interface{})["run"] =
		map[string]interface{}{"alerts": "slack, teams", "findings": "splunk"}
	var out bytes.Buffer
	var got []ran
	if err := newRunner(cfg, true, &out, &got).runAll(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(got) != 2 || got[0] != (ran{operation: "export-findings", to: "splunk", sends: true}) ||
		got[1] != (ran{operation: "export-alerts", to: "slack,teams", alerters: 2}) {
		t.Errorf("ran %+v", got)
	}
	if !strings.Contains(out.String(), "2 of 2 deliveries done.") || strings.Contains(out.String(), "preview") {
		t.Errorf("said:\n%s", out.String())
	}
}

func TestExportRunSteps(t *testing.T) {
	cfg := config.NewConfig()
	if _, err := runSteps(cfg); err == nil || !strings.Contains(err.Error(), "names nothing to deliver") {
		t.Errorf("nothing named: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"run": map[string]interface{}{"targets": "list", "alerts": "slack", "bogus": "x"}}
	if _, err := runSteps(cfg); err == nil || !strings.Contains(err.Error(), "names bogus, targets") {
		t.Errorf("exports run does not deliver: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"run": map[string]interface{}{"alerts": "slack", "tickets": []interface{}{"jira", "github"},
			"findings": "splunk,elastic"}}
	steps, err := runSteps(cfg)
	var names []string
	for _, s := range steps {
		names = append(names, s.String())
	}
	if err != nil || strings.Join(names, "; ") !=
		"findings to splunk; findings to elastic; tickets to jira; tickets to github; alerts to slack" {
		t.Errorf("steps %q, %v", names, err)
	}
}
