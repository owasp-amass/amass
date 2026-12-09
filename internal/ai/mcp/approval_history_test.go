// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What became of each link is listed, across a restart, without the IDs
// that grant the actions.
func TestApprovalLinkOutcomes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "approvals.json")
	now := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	a := &ApprovalLinks{BaseURL: "http://127.0.0.1:1", Path: path, Now: func() time.Time { return now }}
	ok := func() (string, error) { return "merged", nil }
	fails := func() (string, error) { return "", errors.New("the record is gone") }

	links := map[string]string{}
	for msg, act := range map[string]func() (string, error){"Approve p1?": ok, "Approve p2?": fails,
		"Approve p3?": ok, "Approve p4?": ok, "Approve p5?": ok} {
		link, _, err := a.New(msg, act)
		if err != nil {
			t.Fatal(err)
		}
		links[msg] = link[strings.LastIndex(link, "/")+1:]
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	post := func(msg, decision string) {
		resp, err := http.PostForm(srv.URL+approvalPrefix+links[msg], url.Values{"decision": {decision}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	post("Approve p1?", "approve")
	post("Approve p2?", "approve")
	post("Approve p3?", "decline")

	// p4 and p5 expire unused; p6 is given later and still awaits
	now = now.Add(defaultApprovalTTL + time.Minute)
	if _, _, err := a.New("Approve p6?", ok); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Approve p1?": LinkApproved, "Approve p2?": LinkFailed, "Approve p3?": LinkDeclined,
		"Approve p4?": LinkExpired, "Approve p5?": LinkExpired, "Approve p6?": LinkAwaiting}

	// the server restarts
	after := &ApprovalLinks{BaseURL: a.BaseURL, Path: path, Now: a.Now}
	got := after.Outcomes()
	if len(got) != len(want) || got[0].Message != "Approve p6?" {
		t.Fatalf("outcomes = %+v", got)
	}
	for _, o := range got {
		if o.Status != want[o.Message] {
			t.Errorf("%s: %s, want %s", o.Message, o.Status, want[o.Message])
		}
		if o.Message == "Approve p2?" && o.Result != "the record is gone" {
			t.Errorf("the failure is not kept: %+v", o)
		}
	}

	text := OutcomesText(got)
	for _, s := range []string{"6 approval link(s)", "1 approved;", "1 approved, but it failed;", "1 declined;",
		"2 expired unused;", "1 awaiting;", "result: the record is gone"} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}

	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "approvals-history.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range links {
		if strings.Contains(string(data), id) {
			t.Error("the history keeps a link's ID")
		}
	}

	// a week later the old outcomes are gone
	now = now.Add(linkHistoryKeep + time.Hour)
	if _, _, err := after.New("Approve p7?", ok); err != nil {
		t.Fatal(err)
	}
	if got := after.Outcomes(); len(got) != 1 || got[0].Message != "Approve p7?" {
		t.Errorf("after a week: %+v", got)
	}
}
