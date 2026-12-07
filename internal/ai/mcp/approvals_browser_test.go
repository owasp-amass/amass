// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A browser sends an Origin header with the form a page posts, and with
// the no-referrer policy that origin is "null", which the server refuses.
// The approval and key pages use the same-origin policy, so the browser
// sends the page's own origin and the Approve button works.
func TestApprovalPageWorksFromABrowser(t *testing.T) {
	fx := newOperatorFixture(t)
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url}
	cs := connect(t, fx.url, operatorToken, nil)
	start := func() string {
		id := planID(t, cs, "example.net", "passive")
		text, _ := call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.net", "plan_id": id})
		var out struct {
			URL string `json:"approval_url"`
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil || out.URL == "" {
			t.Fatalf("start = %s", text)
		}
		return out.URL
	}
	post := func(link, origin string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, link, strings.NewReader(url.Values{"decision": {"approve"}}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	link := start()
	resp, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	approval, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, page := range []string{string(approval), keyPage.Tree.Root.String()} {
		if !strings.Contains(page, `name="referrer" content="same-origin"`) || strings.Contains(page, "no-referrer") {
			t.Errorf("a form page's referrer policy makes the browser post Origin: null: %.200s", page)
		}
	}

	// what a browser posts under no-referrer: refused, and nothing starts
	if code, _ := post(link, "null"); code != http.StatusForbidden || fx.engine.count() != 0 {
		t.Errorf("Origin: null = %d, %d enumerations", code, fx.engine.count())
	}
	// what it posts under same-origin: the page's own origin
	u, _ := url.Parse(link)
	if code, body := post(link, u.Scheme+"://"+u.Host); code != http.StatusOK || fx.engine.count() != 1 ||
		!strings.Contains(body, "Approved") {
		t.Errorf("same origin = %d, %d enumerations: %s", code, fx.engine.count(), body)
	}
}
