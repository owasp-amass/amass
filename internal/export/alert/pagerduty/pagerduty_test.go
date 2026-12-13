// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pagerduty

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

type event struct {
	RoutingKey string `json:"routing_key"`
	Action     string `json:"event_action"`
	DedupKey   string `json:"dedup_key"`
	Client     string `json:"client"`
	Payload    struct {
		Summary, Source, Severity, Class string
		Details                          map[string]any `json:"custom_details"`
	} `json:"payload"`
}

// Each new finding triggers one event under its fingerprint; a finding
// that is gone resolves its alert only when the settings allow it.
func TestSendAndResolve(t *testing.T) {
	var events []event
	refuse := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var e event
		if err := json.Unmarshal(raw, &e); err != nil || e.RoutingKey != "r0uting" {
			http.Error(w, `{"status":"invalid event","message":"Event object is invalid"}`, http.StatusBadRequest)
			return
		}
		if e.DedupKey == refuse {
			http.Error(w, `{"status":"throttle"}`, http.StatusTooManyRequests)
			return
		}
		events = append(events, e)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"success","dedup_key":"` + e.DedupKey + `"}`))
	}))
	defer ts.Close()
	items := []alert.Item{
		{Fingerprint: "f1", Severity: "high", Title: "Software with a known vulnerability", Asset: "nginx 1.18.0",
			Via: "www.acme.example:443", Rule: "CVE-2021-23017", Vulnerability: "CVE-2021-23017", Fix: "Update it"},
		{Fingerprint: "f2", Severity: "medium", Title: "Staff named in public records", Rule: "people/named_staff", Count: 14},
		{Fingerprint: "f3", Severity: "low", Title: strings.Repeat("é", 800), Rule: "x/y"},
	}

	c, err := New(map[string]string{"url": ts.URL}, " r0uting ")
	if err != nil {
		t.Fatal(err)
	}
	sent, err := c.Send(context.Background(), "Acme Example", items)
	if err != nil || sent != 3 || len(events) != 3 {
		t.Fatalf("%d sent, %d events, %v", sent, len(events), err)
	}
	if e := events[0]; e.Action != "trigger" || e.DedupKey != "f1" || e.Client != "OWASP Amass" ||
		e.Payload.Summary != "CVE-2021-23017 in nginx 1.18.0 on www.acme.example:443 (Acme Example)" ||
		e.Payload.Source != "nginx 1.18.0" || e.Payload.Severity != "error" || e.Payload.Class != "CVE-2021-23017" ||
		e.Payload.Details["fix"] != "Update it" || e.Payload.Details["subject"] != "Acme Example" {
		t.Errorf("the event of a vulnerability: %+v", e)
	}
	if e := events[1]; e.Payload.Source != "Acme Example" || e.Payload.Severity != "warning" ||
		e.Payload.Summary != "Staff named in public records (14) (Acme Example)" {
		t.Errorf("the event of a finding that names nothing: %+v", e)
	}
	if e := events[2]; e.Payload.Severity != "info" || len(e.Payload.Summary) > 1024 ||
		strings.ContainsRune(e.Payload.Summary, '�') {
		t.Errorf("a long summary: %d bytes", len(e.Payload.Summary))
	}

	// nothing is resolved unless the settings say so
	if n, err := c.Resolve(context.Background(), "Acme Example", []string{"f1", "f2"}); n != 0 || err != nil || len(events) != 3 {
		t.Errorf("resolved %d without being allowed to, %v", n, err)
	}
	c, err = New(map[string]string{"url": ts.URL, "resolve": "true"}, "r0uting")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.Resolve(context.Background(), "Acme Example", []string{"f1", "f2"}); n != 2 || err != nil ||
		events[4].Action != "resolve" || events[4].DedupKey != "f2" || events[4].Payload.Summary != "" {
		t.Errorf("resolved %d, %v: %+v", n, err, events[3:])
	}

	// a failure says how many went before it, and never the key
	refuse = "f2"
	sent, err = c.Send(context.Background(), "Acme Example", items)
	if err == nil || sent != 1 || !strings.Contains(err.Error(), "429") || strings.Contains(err.Error(), "r0uting") {
		t.Errorf("a refusal at the second event: %d sent, %v", sent, err)
	}

	for name, err := range map[string]error{
		"no key":          newError(nil, ""),
		"in the clear":    newError(map[string]string{"url": "http://events.acme.example/v2/enqueue"}, "k"),
		"resolve: always": newError(map[string]string{"resolve": "always"}, "k"),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := newError(nil, ""); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export PagerDuty apikey") {
		t.Errorf("no key: %v", err)
	}
	if c, err := New(nil, "k"); err != nil || c.address != DefaultURL {
		t.Errorf("the default address: %v", err)
	}
}

func newError(settings map[string]string, key string) error {
	_, err := New(settings, key)
	return err
}
