// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package jira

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

// site is a Jira that keeps issues with their labels and comments.
type site struct {
	mu       sync.Mutex
	issues   []map[string]any
	comments map[string][]string
	done     map[string]bool
	requests []string
	// api is the start of the paths it answers, search its search's
	// path, and auth the Authorization it takes
	api, search, auth string
}

// cloudSite is a Jira Cloud that takes sec@acme.example and t0ken as
// Basic.
func cloudSite() *site {
	return &site{comments: map[string][]string{}, done: map[string]bool{}, api: "/rest/api/3",
		search: "/rest/api/3/search/jql", auth: "Basic c2VjQGFjbWUuZXhhbXBsZTp0MGtlbg=="}
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != s.auth {
		http.Error(w, `{"errorMessages":["You are not authenticated"]}`, http.StatusUnauthorized)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == s.search:
		var q struct {
			JQL string `json:"jql"`
		}
		_ = json.Unmarshal(raw, &q)
		var found []map[string]any
		for _, issue := range s.issues {
			for _, label := range issue["labels"].([]string) {
				if strings.Contains(q.JQL, `labels = "`+label+`"`) && strings.Contains(q.JQL, `project = "SEC"`) {
					category := "new"
					if s.done[issue["key"].(string)] {
						category = "done"
					}
					found = append(found, map[string]any{"key": issue["key"], "fields": map[string]any{
						"status": map[string]any{"statusCategory": map[string]string{"key": category}}}})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issues": found})
	case r.Method == http.MethodPost && r.URL.Path == s.api+"/issue":
		var in struct {
			Fields struct {
				Project     map[string]string `json:"project"`
				Type        map[string]string `json:"issuetype"`
				Summary     string            `json:"summary"`
				Labels      []string          `json:"labels"`
				Description json.RawMessage   `json:"description"`
			} `json:"fields"`
		}
		if err := json.Unmarshal(raw, &in); err != nil || in.Fields.Project["key"] != "SEC" || in.Fields.Summary == "" {
			http.Error(w, `{"errors":{"project":"project is required"}}`, http.StatusBadRequest)
			return
		}
		key := fmt.Sprintf("SEC-%d", len(s.issues)+1)
		s.issues = append(s.issues, map[string]any{"key": key, "labels": in.Fields.Labels, "summary": in.Fields.Summary,
			"type": in.Fields.Type["name"], "description": string(in.Fields.Description)})
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "10001", "key": key})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, s.api+"/issue/") &&
		strings.HasSuffix(r.URL.Path, "/comment"):
		key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, s.api+"/issue/"), "/comment")
		s.comments[key] = append(s.comments[key], string(raw))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"1"}`))
	case strings.HasPrefix(r.URL.Path, s.api+"/issue/") && strings.HasSuffix(r.URL.Path, "/transitions"):
		key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, s.api+"/issue/"), "/transitions")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"transitions":[{"id":"11","name":"Start work","to":{"name":"In Progress"}},` +
				`{"id":"31","name":"Close issue","to":{"name":"Done"}}]}`))
			return
		}
		var in struct {
			Transition struct {
				ID string `json:"id"`
			} `json:"transition"`
		}
		_ = json.Unmarshal(raw, &in)
		if in.Transition.ID == "31" {
			s.done[key] = true
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// A ticket's issue is found by its key, created when there is none, with
// what it says as plain text, and commented on; nothing else is done to
// an issue.
func TestTickets(t *testing.T) {
	s := cloudSite()
	ts := httptest.NewServer(s)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL + "/", "project": "SEC"}
	ctx := context.Background()
	c, err := New(settings, Auth{Username: "sec@acme.example", Token: "t0ken"})
	if err != nil {
		t.Fatal(err)
	}
	tk := ticket.Ticket{Key: ticket.Key("Organization", "Acme Example", "exposure/remote_access"), Subject: "Acme Example",
		Rule: "exposure/remote_access", Title: "Remote access open to the Internet", Severity: "high",
		Fix: "Put it behind a gateway", Assets: []string{"198.51.100.7:3389", "[click](https://evil.acme.example)"}}

	if id, _, _, err := c.Find(ctx, tk.Key); err != nil || id != "" {
		t.Fatalf("an issue that is not there: %q, %v", id, err)
	}
	id, shown, err := c.Create(ctx, tk)
	if err != nil || id != "SEC-1" || shown != "SEC-1" {
		t.Fatalf("created %q shown as %q, %v", id, shown, err)
	}
	issue := s.issues[0]
	description := issue["description"].(string)
	if issue["summary"] != "Remote access open to the Internet (Acme Example)" || issue["type"] != "Task" ||
		strings.Join(issue["labels"].([]string), " ") != "amass "+tk.Key ||
		!strings.Contains(description, `"type":"doc"`) || !strings.Contains(description, `"type":"bulletList"`) ||
		!strings.Contains(description, `"text":"[click](https://evil.acme.example)"`) ||
		!strings.Contains(description, "Fix: Put it behind a gateway") || !strings.Contains(description, tk.Key) ||
		strings.Contains(description, `"text":""`) {
		t.Errorf("the issue: %v", issue)
	}
	found, _, closed, err := c.Find(ctx, tk.Key)
	if err != nil || found != "SEC-1" || closed {
		t.Errorf("the issue found: %q closed %v, %v", found, closed, err)
	}
	s.done["SEC-1"] = true
	if _, _, closed, _ := c.Find(ctx, tk.Key); !closed {
		t.Error("an issue that is done is not said to be")
	}
	if err := c.Note(ctx, "SEC-1", tk.Changed(), tk.Listed()); err != nil || len(s.comments["SEC-1"]) != 1 ||
		!strings.Contains(s.comments["SEC-1"][0], "the affected assets changed. Affected: 2.") ||
		!strings.Contains(s.comments["SEC-1"][0], "198.51.100.7:3389") {
		t.Errorf("the comment: %v, %v", s.comments, err)
	}
	if err := c.Note(ctx, "SEC-1", ticket.Gone, nil); err != nil || strings.Contains(s.comments["SEC-1"][1], "bulletList") {
		t.Errorf("a comment with no list: %v, %v", s.comments["SEC-1"], err)
	}
	for _, req := range s.requests {
		if !strings.HasPrefix(req, "POST /rest/api/3/search/jql") && req != "POST /rest/api/3/issue" &&
			req != "POST /rest/api/3/issue/SEC-1/comment" {
			t.Errorf("a request that edits, moves or deletes: %s", req)
		}
	}
	if _, _, _, err := c.Find(ctx, `x" OR project = "OTHER`); err == nil {
		t.Error("a key that is not one was put into a query")
	}

	settings["issue_type"] = "Bug"
	other, _ := New(settings, Auth{Username: "sec@acme.example", Token: "t0ken"})
	if _, _, err := other.Create(ctx, tk); err != nil || s.issues[1]["type"] != "Bug" {
		t.Errorf("an issue of the type named: %v", err)
	}
	wrong, _ := New(settings, Auth{Username: "sec@acme.example", Token: "s3cret-wrong"})
	if _, _, _, err := wrong.Find(ctx, tk.Key); err == nil || !strings.Contains(err.Error(), "401") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a wrong token: %v", err)
	}
	for name, err := range map[string]error{
		"no settings":             newError(nil, Auth{Username: "a", Token: "b"}),
		"a project with a quote":  newError(map[string]string{"url": ts.URL, "project": `SEC" OR 1=1`}, Auth{Username: "a", Token: "b"}),
		"a project in lower case": newError(map[string]string{"url": ts.URL, "project": "sec"}, Auth{Username: "a", Token: "b"}),
		"no token":                newError(settings, Auth{Username: "sec@acme.example"}),
		"a password on Cloud":     newError(settings, Auth{Username: "sec@acme.example", Password: "p"}),
		"no such deployment": newError(map[string]string{"url": ts.URL, "project": "SEC", "deployment": "server"},
			Auth{Username: "a", Token: "b"}),
		"in the clear": newError(map[string]string{"url": "http://jira.acme.example", "project": "SEC"},
			Auth{Username: "a", Token: "b"}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := newError(nil, Auth{}); err == nil || !strings.Contains(err.Error(), "options.export.jira lacks url and project") {
		t.Errorf("no settings: %v", err)
	}
	if err := newError(settings, Auth{}); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export Jira username") {
		t.Errorf("no credentials: %v", err)
	}
}

func newError(settings map[string]string, auth Auth) error {
	_, err := New(settings, auth)
	return err
}

// On Jira Data Center the same tickets go through REST API 2, as wiki
// markup in which nothing collected is read as markup, with a personal
// access token as a Bearer token or a username and password as Basic.
func TestDataCenter(t *testing.T) {
	s := &site{comments: map[string][]string{}, done: map[string]bool{}, api: "/rest/api/2",
		search: "/rest/api/2/search", auth: "Bearer pAt-t0ken"}
	ts := httptest.NewServer(s)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL, "project": "SEC", "deployment": "DataCenter"}
	ctx := context.Background()
	c, err := New(settings, Auth{Username: "sec", Token: "pAt-t0ken", Password: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	tk := ticket.Ticket{Key: ticket.Key("Organization", "Acme Example", "exposure/remote_access"), Subject: "Acme Example",
		Rule: "exposure/remote_access", Title: "Remote access open to the Internet", Severity: "high",
		Fix: "Put it behind a gateway", Assets: []string{"198.51.100.7:3389", "[click|https://evil.acme.example]",
			"{html}<b>x</b>{html}", "h1. loud", "*bold* _it_ [~admin] :) (y) a\\\\b"}}
	if id, _, _, err := c.Find(ctx, tk.Key); err != nil || id != "" {
		t.Fatalf("an issue that is not there: %q, %v", id, err)
	}
	if id, _, err := c.Create(ctx, tk); err != nil || id != "SEC-1" {
		t.Fatalf("created %q, %v", id, err)
	}
	var description string
	if err := json.Unmarshal([]byte(s.issues[0]["description"].(string)), &description); err != nil {
		t.Fatalf("the description is not text: %v", err)
	}
	for _, markup := range []string{"[", "]", "{", "}", "|", "*", "_", ":)", "(y)", "~", "\\", "h1.", "<", "://"} {
		if strings.Contains(strings.ReplaceAll(description, "\n* ", "\n"), markup) {
			t.Errorf("%q is left in the description: %s", markup, description)
		}
	}
	if !strings.Contains(description, "\n* 198.51.100.7&#58;3389\n") || !strings.Contains(description, "h1&#46; loud") ||
		!strings.Contains(description, "Fix&#58; Put it behind a gateway") || !strings.Contains(description, "\n\n") {
		t.Errorf("the description: %s", description)
	}
	if found, _, _, err := c.Find(ctx, tk.Key); err != nil || found != "SEC-1" {
		t.Errorf("found %q, %v", found, err)
	}
	if err := c.Note(ctx, "SEC-1", tk.Changed(), tk.Listed()); err != nil || len(s.comments["SEC-1"]) != 1 ||
		!strings.Contains(s.comments["SEC-1"][0], `"body":"`) || strings.Contains(s.comments["SEC-1"][0], `"type"`) {
		t.Errorf("the comment: %v, %v", s.comments, err)
	}
	for _, req := range s.requests {
		if req != "POST /rest/api/2/search" && req != "POST /rest/api/2/issue" && req != "POST /rest/api/2/issue/SEC-1/comment" {
			t.Errorf("a request Jira Data Center was not meant to get: %s", req)
		}
	}

	// a username and its password, when there is no token
	s.auth = "Basic c2VjOnBAc3M=" // sec:p@ss
	basic, err := New(settings, Auth{Username: "sec", Password: "p@ss"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := basic.Find(ctx, tk.Key); err != nil {
		t.Errorf("a username and password: %v", err)
	}
	for name, auth := range map[string]Auth{"nothing": {}, "a username alone": {Username: "sec"},
		"a username with an empty password": {Username: "sec", Password: " "}} {
		if err := newError(settings, auth); err == nil || !strings.Contains(err.Error(), "personal access token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Wiki markup shows each line as it is.
func TestPlainWiki(t *testing.T) {
	for in, want := range map[string]string{
		"plain words 12":        "plain words 12",
		"bq. said":              "bq&#46; said",
		"H3. said":              "H3&#46; said",
		"a h1. b":               "a h1. b",
		"two\nlines\\\\":        "two lines&#92;&#92;",
		"-strike- +ins+ ^sup^":  "&#45;strike&#45; &#43;ins&#43; &#94;sup&#94;",
		"{noformat}":            "&#123;noformat&#125;",
		"a&#42;b":               "a&#38;&#35;42&#59;b",
		"https://acme.example/": "https&#58;//acme.example/",
	} {
		if got := plainWiki(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Only with close_transition does Amass close an issue: it finds the
// transition by its name or the status it goes to, comments, and takes
// it; an issue it cannot close is left without a comment.
func TestClose(t *testing.T) {
	s := cloudSite()
	ts := httptest.NewServer(s)
	defer ts.Close()
	ctx := context.Background()
	auth := Auth{Username: "sec@acme.example", Token: "t0ken"}
	settings := map[string]string{"url": ts.URL, "project": "SEC"}
	never, err := New(settings, auth)
	if err != nil {
		t.Fatal(err)
	}
	if never.Closes() || never.Close(ctx, "SEC-1", ticket.GoneClosing) == nil || len(s.requests) != 0 {
		t.Errorf("a client with no close_transition closed: %v", s.requests)
	}
	for _, name := range []string{"Done", "close ISSUE"} {
		settings["close_transition"] = name
		c, err := New(settings, auth)
		if err != nil {
			t.Fatal(err)
		}
		s.done, s.comments = map[string]bool{}, map[string][]string{}
		if err := c.Close(ctx, "SEC-1", ticket.GoneClosing); err != nil || !c.Closes() || !s.done["SEC-1"] ||
			len(s.comments["SEC-1"]) != 1 || !strings.Contains(s.comments["SEC-1"][0], "so it closes this ticket") {
			t.Errorf("close_transition %q: %v, done %v, comments %v", name, err, s.done, s.comments)
		}
	}
	settings["close_transition"] = "Resolved"
	c, _ := New(settings, auth)
	s.done, s.comments = map[string]bool{}, map[string][]string{}
	if err := c.Close(ctx, "SEC-1", ticket.GoneClosing); err == nil || !strings.Contains(err.Error(), `"Close issue"`) ||
		len(s.comments["SEC-1"]) != 0 || s.done["SEC-1"] {
		t.Errorf("a transition the workflow lacks: %v, comments %v", err, s.comments)
	}
	if err := c.Close(ctx, "SEC-1/../x", "x"); err == nil {
		t.Error("an issue key that is a path was accepted")
	}
}
