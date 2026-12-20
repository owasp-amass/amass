// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

func findings() []export.Finding {
	return []export.Finding{
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "info",
			Asset: "Pat Example", AssetType: "Person"},
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
			Asset: "vpn.acme.example", AssetType: "FQDN"},
		{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
			Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "CVE-2021-23017"},
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "high",
			Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "high", Count: 14},
	}
}

// The items are the findings at least as severe as asked for, most
// severe first, each said in a line that names no person; every finding
// has a fingerprint, whatever its severity.
func TestItems(t *testing.T) {
	items, all, err := Items("Organization", "Acme Example", findings(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || len(all) != 5 {
		t.Fatalf("%d items at the default severity, %d fingerprints", len(items), len(all))
	}
	for i, want := range []string{"CVE-2021-23017 in nginx 1.18.0 on www.acme.example:443",
		"Remote access open to the Internet: 198.51.100.7:3389", "Staff named in public records (14)"} {
		if got := items[i].Headline(); got != want || items[i].Severity != "high" || !all[items[i].Fingerprint] {
			t.Errorf("item %d: %q (%s)", i, got, items[i].Severity)
		}
	}
	every, _, err := Items("Organization", "Acme Example", findings(), "INFO")
	if err != nil || len(every) != 5 || every[3].Severity != "medium" || every[4].Severity != "info" {
		t.Errorf("every finding: %d, %v", len(every), err)
	}
	if h := every[4].Headline(); h != "Staff named in public records" || every[4].Asset != "" {
		t.Errorf("a person is named: %q", h)
	}
	if _, _, err := Items("Organization", "Acme Example", findings(), "urgent"); err == nil {
		t.Error("a severity that is not one was accepted")
	}
	if c := Chunks(every, 2); len(c) != 3 || len(c[0]) != 2 || len(c[2]) != 1 || len(Chunks(nil, 2)) != 0 {
		t.Errorf("chunks: %v", c)
	}
	if Heading("Acme Example", 1) != "OWASP Amass: 1 new finding for Acme Example" ||
		Heading("Acme Example", 3) != "OWASP Amass: 3 new findings for Acme Example" {
		t.Error("the heading")
	}
}

// The memory keeps what each destination was told about each subject,
// says what is new and what is gone, and is written whole.
func TestMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "alerts.json")
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	items, all, _ := Items("Organization", "Acme Example", findings(), "info")
	key := Key("Slack", "Organization", "Acme Example")
	if key != Key("slack", "Organization", "ACME example") || key == Key("teams", "Organization", "Acme Example") ||
		key == Key("slack", "Organization", "Acme Holdings") {
		t.Errorf("the key %q", key)
	}
	if unsent := m.Unsent(key, items); len(unsent) != 5 {
		t.Errorf("%d of 5 are new to an empty memory", len(unsent))
	}
	m.Mark(key, items[:3], time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC))
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	m, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if unsent := m.Unsent(key, items); len(unsent) != 2 || unsent[0].Fingerprint != items[3].Fingerprint {
		t.Errorf("%d are new after three were sent", len(unsent))
	}
	if other := m.Unsent(Key("teams", "Organization", "Acme Example"), items); len(other) != 5 {
		t.Errorf("another destination was told %d already", 5-len(other))
	}
	if gone := m.Gone(key, all); len(gone) != 0 {
		t.Errorf("gone while all are there: %v", gone)
	}
	delete(all, items[0].Fingerprint)
	gone := m.Gone(key, all)
	if len(gone) != 1 || gone[0] != items[0].Fingerprint {
		t.Errorf("gone: %v", gone)
	}
	m.Forget(key, gone)
	if unsent := m.Unsent(key, items); len(unsent) != 3 {
		t.Errorf("a finding forgotten is not new again: %d", len(unsent))
	}
	m.Forget(key, []string{items[1].Fingerprint, items[2].Fingerprint})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "acme example") {
		t.Errorf("a subject with nothing sent is still kept: %s", raw)
	}

	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "move it aside") {
		t.Errorf("a memory that does not read: %v", err)
	}
}

// A request that fails says who refused it and what was said, and never
// the address, which for a webhook is itself the secret.
func TestPost(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services/T0/B0/s3cret" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "no such hook", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()
	if reply, err := Post(context.Background(), nil, ts.URL+"/services/T0/B0/s3cret", map[string]string{"text": "x"}); err != nil ||
		string(reply) != "ok" {
		t.Errorf("a post: %q, %v", reply, err)
	}
	_, err := Post(context.Background(), nil, ts.URL+"/services/T0/B0/wr0ng-s3cret", map[string]string{"text": "x"})
	if err == nil || !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "no such hook") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a refusal: %v", err)
	}
	if _, err := Post(context.Background(), nil, "https://hooks.acme.example/\x7fs3cret", nil); err == nil ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("an address that is not one: %v", err)
	}
}

// Keeping the items of some kinds keeps their order and leaves every
// finding's fingerprint, so the findings of other kinds are not gone.
func TestOfKinds(t *testing.T) {
	items, all, err := Items("Organization", "Acme Example", findings(), "info")
	if err != nil {
		t.Fatal(err)
	}
	kept := OfKinds(items, []string{"REMOTE_ACCESS"})
	if len(kept) != 2 {
		t.Fatalf("kept %+v", kept)
	}
	for _, it := range kept {
		if it.Kind != "remote_access" {
			t.Errorf("kept %+v", it)
		}
	}
	if kept[0].Severity != export.SeverityHigh {
		t.Errorf("the order changed: %+v", kept)
	}
	if len(all) != len(findings()) {
		t.Errorf("fingerprints = %d, want every finding's", len(all))
	}
	if OfKinds(items, nil) != nil {
		t.Error("no kinds kept something")
	}
}
