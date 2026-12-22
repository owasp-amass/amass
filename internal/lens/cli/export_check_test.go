// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// fakeMISPServer answers MISP's version to the right key alone.
func fakeMISPServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "right-key" || r.URL.Path != "/servers/getVersion" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"name":"Authentication failed.","message":"Authentication failed."}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"version":"2.5.20"}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func resultsByName(results []CheckResult) map[string]CheckResult {
	out := map[string]CheckResult{}
	for _, r := range results {
		out[r.Name+"/"+r.Use] = r
	}
	return out
}

// What is set up is checked, what can be asked is asked, what can only
// be sent to is made ready, and what is not set up is counted.
func TestCheckSystems(t *testing.T) {
	cfg := config.NewConfig()
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"misp":   map[string]interface{}{"url": fakeMISPServer(t)},
		"netbox": map[string]interface{}{"url": "http://netbox.acme.example"},
	}
	none := func(string) (string, bool) { return "", false }
	environ := []string{"AMASS_SECRET_MISP_APIKEY=right-key", "AMASS_SECRET_NETBOX_APIKEY=t",
		"AMASS_SECRET_SLACK_SECRET=https://hooks.acme.example/services/s3cret"}
	results, left, err := checkSystems(context.Background(), cfg, nil, none, environ, nil)
	if err != nil {
		t.Fatal(err)
	}
	by := resultsByName(results)
	if r := by["misp/MISP event (export misp -to)"]; r.State != checkOK {
		t.Errorf("MISP: %+v", r)
	}
	if r := by["slack/alerts"]; r.State != checkReady || !strings.Contains(r.Detail, "not contacted") {
		t.Errorf("Slack: %+v", r)
	}
	if r := by["netbox/inventory (export inventory -to, reconcile -from)"]; r.State != checkProblem ||
		!strings.Contains(r.Detail, "https") {
		t.Errorf("NetBox in the clear: %+v", r)
	}
	if len(left) == 0 || slices.Contains(left, "misp") || !slices.Contains(left, "jira") || len(results) != 3 {
		t.Errorf("%d checked, %v left: %+v", len(results), left, results)
	}
	for _, r := range results {
		if strings.Contains(r.Detail, "s3cret") || strings.Contains(r.Detail, "right-key") {
			t.Errorf("a secret was said: %+v", r)
		}
	}

	// a wrong key is found out, and one named is checked though not set up
	environ[0] = "AMASS_SECRET_MISP_APIKEY=wrong-key"
	results, _, err = checkSystems(context.Background(), cfg, nil, none, environ, []string{"misp", "opencti"})
	if err != nil {
		t.Fatal(err)
	}
	by = resultsByName(results)
	if r := by["misp/MISP event (export misp -to)"]; r.State != checkUnreached ||
		!strings.Contains(r.Detail, "Authentication failed") {
		t.Errorf("MISP with a wrong key: %+v", r)
	}
	if r := by["opencti/STIX bundle (export stix -to)"]; r.State != checkNotSetUp || !strings.Contains(r.Detail, "lacks url") {
		t.Errorf("OpenCTI not set up: %+v", r)
	}
	if _, _, err := checkSystems(context.Background(), cfg, nil, none, environ, []string{"bogus"}); err == nil ||
		!strings.Contains(err.Error(), "misp") {
		t.Errorf("-to bogus: %v", err)
	}
	if len(checkNames()) < 20 {
		t.Errorf("only %d systems are known", len(checkNames()))
	}
}

func TestWriteChecks(t *testing.T) {
	results := []CheckResult{{Name: "misp", Use: "MISP event", State: checkOK, Detail: "answers"},
		{Name: "slack", Use: "alerts", State: checkReady}}
	var out bytes.Buffer
	if err := writeChecks(&out, "text", results, []string{"github", "jira", "teams"}); err != nil ||
		!strings.Contains(out.String(), "misp") || !strings.Contains(out.String(), "Not set up: github, jira, teams") {
		t.Errorf("%v\n%s", err, out.String())
	}
	out.Reset()
	results = append(results, CheckResult{Name: "netbox", State: checkProblem, Detail: "x"})
	err := writeChecks(&out, "jsonl", results, nil)
	if err == nil || !strings.Contains(err.Error(), "1 system is not usable") ||
		strings.Count(out.String(), "\n") != 3 || !strings.Contains(out.String(), `"state":"problem"`) {
		t.Errorf("%v\n%s", err, out.String())
	}
	out.Reset()
	if err := writeChecks(&out, "text", nil, nil); err != nil || !strings.Contains(out.String(), "No system is set up") {
		t.Errorf("%v %s", err, out.String())
	}
}
