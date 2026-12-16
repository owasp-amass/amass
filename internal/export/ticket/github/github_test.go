// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

const testToken = "not-a-real-token"

type issue struct {
	Number int      `json:"number"`
	Title  string   `json:"title"`
	Body   string   `json:"body"`
	State  string   `json:"state"`
	Labels []string `json:"-"`
	URL    string   `json:"html_url"`
	Reason string   `json:"-"`
}

// fakeGitHub keeps issues as GitHub's API does, by number, with labels.
type fakeGitHub struct {
	mu       sync.Mutex
	issues   []*issue
	comments map[int][]string
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"message":"Bad credentials","documentation_url":"https://docs.github.example"}`)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var in map[string]any
	_ = json.Unmarshal(body, &in)
	base := "/repos/acme/security/issues"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/security":
		_, _ = fmt.Fprint(w, `{"full_name":"acme/security","has_issues":true}`)
	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/no-issues":
		_, _ = fmt.Fprint(w, `{"full_name":"acme/no-issues","has_issues":false}`)
	case r.Method == http.MethodGet && r.URL.Path == base:
		label := r.URL.Query().Get("labels")
		out := []map[string]any{{"number": 99, "html_url": "x", "state": "open", "pull_request": map[string]any{}}}
		for _, i := range f.issues {
			for _, l := range i.Labels {
				if l == label {
					out = append(out, map[string]any{"number": i.Number, "html_url": i.URL, "state": i.State})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && r.URL.Path == base:
		i := &issue{Number: len(f.issues) + 1, State: "open"}
		i.Title, _ = in["title"].(string)
		i.Body, _ = in["body"].(string)
		for _, l := range in["labels"].([]any) {
			i.Labels = append(i.Labels, l.(string))
		}
		i.URL = fmt.Sprintf("https://github.example/acme/security/issues/%d", i.Number)
		f.issues = append(f.issues, i)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(i)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
		var n int
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/"), "%d", &n)
		text, _ := in["body"].(string)
		f.comments[n] = append(f.comments[n], text)
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"id":1}`)
	case r.Method == http.MethodPatch:
		var n int
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/"), "%d", &n)
		f.issues[n-1].State, _ = in["state"].(string)
		f.issues[n-1].Reason, _ = in["state_reason"].(string)
		_, _ = fmt.Fprint(w, `{}`)
	default:
		http.NotFound(w, r)
	}
}

func testClient(t *testing.T, settings map[string]string) (*Client, *fakeGitHub) {
	t.Helper()
	f := &fakeGitHub{comments: map[int][]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if settings == nil {
		settings = map[string]string{}
	}
	settings["repository"], settings["url"] = "acme/security", srv.URL
	c, err := New(settings, testToken)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	return c, f
}

func TestIssueLife(t *testing.T) {
	c, f := testClient(t, map[string]string{"close": "true"})
	ctx := context.Background()
	tk := ticket.Ticket{Key: "amass-0123456789abcdef", Subject: "owasp.org", Title: "Remote access is exposed",
		Severity: "high", Assets: []string{"203.0.113.11:22"}, Closes: true}
	if id, _, _, err := c.Find(ctx, tk.Key); err != nil || id != "" {
		t.Fatalf("an issue was found before one was made: %q %v", id, err)
	}
	id, shown, err := c.Create(ctx, tk)
	if err != nil || id != "1" || !strings.HasSuffix(shown, "/issues/1") {
		t.Fatalf("%q %q %v", id, shown, err)
	}
	i := f.issues[0]
	if i.Title != tk.Summary() || strings.Join(i.Labels, ",") != "amass,"+tk.Key ||
		!strings.Contains(i.Body, "- `203.0.113.11:22`") || !strings.Contains(i.Body, "owasp\\.org") {
		t.Errorf("issue %+v", i)
	}
	// a pull request with the label is not the ticket's issue
	if found, _, closed, err := c.Find(ctx, tk.Key); err != nil || found != "1" || closed {
		t.Errorf("found %q %v %v", found, closed, err)
	}
	if err := c.Note(ctx, id, "the affected assets changed", []string{"203.0.113.12:22"}); err != nil ||
		!strings.Contains(f.comments[1][0], "`203.0.113.12:22`") {
		t.Errorf("%v %v", err, f.comments)
	}
	if err := c.Close(ctx, id, ticket.GoneClosing); err != nil || i.State != "closed" || i.Reason != "completed" {
		t.Errorf("%v %+v", err, i)
	}
	if _, _, closed, _ := c.Find(ctx, tk.Key); !closed {
		t.Error("a closed issue was found open")
	}
}

func TestRefusals(t *testing.T) {
	c, _ := testClient(t, nil)
	if c.Closes() || c.Close(context.Background(), "1", "x") == nil {
		t.Error("an issue was closed when close is not set")
	}
	if err := c.Note(context.Background(), "1/../2", "x", nil); err == nil {
		t.Error("an issue's number with a path in it was taken")
	}
	if _, _, _, err := c.Find(context.Background(), "amass-x,y"); err == nil {
		t.Error("a key with a comma was taken")
	}
	c.token = "wrong-token"
	if _, _, err := c.Create(context.Background(), ticket.Ticket{Key: "amass-1"}); err == nil ||
		!strings.Contains(err.Error(), "Bad credentials") || strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("%v", err)
	}
	for name, settings := range map[string]map[string]string{
		"no repository":    {},
		"a path":           {"repository": "acme/security/x"},
		"a parent":         {"repository": "../security"},
		"in the clear":     {"repository": "acme/security", "url": "http://github.acme.example/api/v3"},
		"a close not said": {"repository": "acme/security", "close": "maybe"},
	} {
		if _, err := New(settings, testToken); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := New(map[string]string{"repository": "acme/security"}, ""); err == nil {
		t.Error("no token was taken")
	}
	if c, err := New(map[string]string{"repository": "acme/security"}, testToken); err != nil || c.api != DefaultAPI {
		t.Errorf("%v", err)
	}
}

func TestCheck(t *testing.T) {
	c, f := testClient(t, nil)
	if err := c.Check(context.Background()); err != nil || len(f.issues) != 0 {
		t.Errorf("%v", err)
	}
	c.repo = "acme/no-issues"
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "issues turned off") {
		t.Errorf("%v", err)
	}
	c.repo = "acme/gone"
	if err := c.Check(context.Background()); err == nil {
		t.Error("a repository that is not there was checked")
	}
}
