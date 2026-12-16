// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gitlab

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
	IID         int    `json:"iid"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Labels      string `json:"-"`
	State       string `json:"state"`
	URL         string `json:"web_url"`
}

// fakeGitLab keeps one project's issues as GitLab's API does. The
// project is asked for by its path with the slash escaped.
type fakeGitLab struct {
	mu     sync.Mutex
	issues []*issue
	notes  map[int][]string
	paths  []string
}

func (f *fakeGitLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.EscapedPath())
	if r.Header.Get("PRIVATE-TOKEN") != testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"message":"401 Unauthorized"}`)
		return
	}
	base := "/api/v4/projects/acme%2Fsecurity/issues"
	path := r.URL.EscapedPath()
	body, _ := io.ReadAll(r.Body)
	var in map[string]string
	_ = json.Unmarshal(body, &in)
	switch {
	case r.Method == http.MethodGet && path == "/api/v4/projects/acme%2Fsecurity":
		_, _ = fmt.Fprint(w, `{"id":42,"path_with_namespace":"acme/security"}`)
	case r.Method == http.MethodGet && path == base:
		var out []*issue
		for _, i := range f.issues {
			for _, l := range strings.Split(i.Labels, ",") {
				if l == r.URL.Query().Get("labels") {
					out = append(out, i)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && path == base:
		i := &issue{IID: len(f.issues) + 1, Title: in["title"], Description: in["description"], Labels: in["labels"],
			State: "opened"}
		i.URL = fmt.Sprintf("https://gitlab.example/acme/security/-/issues/%d", i.IID)
		f.issues = append(f.issues, i)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(i)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/notes"):
		var n int
		_, _ = fmt.Sscanf(strings.TrimPrefix(path, base+"/"), "%d", &n)
		f.notes[n] = append(f.notes[n], in["body"])
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"id":1}`)
	case r.Method == http.MethodPut:
		var n int
		_, _ = fmt.Sscanf(strings.TrimPrefix(path, base+"/"), "%d", &n)
		if in["state_event"] == "close" {
			f.issues[n-1].State = "closed"
		}
		_, _ = fmt.Fprint(w, `{}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"message":"404 Project Not Found"}`)
	}
}

func testClient(t *testing.T, settings map[string]string) (*Client, *fakeGitLab) {
	t.Helper()
	f := &fakeGitLab{notes: map[int][]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if settings == nil {
		settings = map[string]string{}
	}
	if settings["project"] == "" {
		settings["project"] = "acme/security"
	}
	settings["url"] = srv.URL
	c, err := New(settings, testToken)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	return c, f
}

func TestIssueLife(t *testing.T) {
	c, f := testClient(t, map[string]string{"close": "yes"})
	ctx := context.Background()
	tk := ticket.Ticket{Key: "amass-0123456789abcdef", Subject: "owasp.org", Title: "Remote access is exposed",
		Severity: "high", Assets: []string{"203.0.113.11:22"}}
	if id, _, _, err := c.Find(ctx, tk.Key); err != nil || id != "" {
		t.Fatalf("%q %v", id, err)
	}
	id, shown, err := c.Create(ctx, tk)
	if err != nil || id != "1" || !strings.HasSuffix(shown, "/-/issues/1") {
		t.Fatalf("%q %q %v %v", id, shown, err, f.paths)
	}
	i := f.issues[0]
	if i.Labels != "amass,"+tk.Key || !strings.Contains(i.Description, "- `203.0.113.11:22`") {
		t.Errorf("%+v", i)
	}
	if found, _, closed, err := c.Find(ctx, tk.Key); err != nil || found != "1" || closed {
		t.Errorf("%q %v %v", found, closed, err)
	}
	if err := c.Close(ctx, id, ticket.GoneClosing); err != nil || i.State != "closed" || len(f.notes[1]) != 1 {
		t.Errorf("%v %+v %v", err, i, f.notes)
	}
	if _, _, closed, _ := c.Find(ctx, tk.Key); !closed {
		t.Error("a closed issue was found open")
	}
}

func TestRefusals(t *testing.T) {
	c, _ := testClient(t, map[string]string{"project": "other/project"})
	if _, _, _, err := c.Find(context.Background(), "amass-1"); err == nil ||
		!strings.Contains(err.Error(), "404 Project Not Found") {
		t.Errorf("%v", err)
	}
	c.token = "wrong-token"
	if _, _, err := c.Create(context.Background(), ticket.Ticket{Key: "amass-1"}); err == nil ||
		strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("%v", err)
	}
	if c.Closes() || c.Close(context.Background(), "1", "x") == nil {
		t.Error("an issue was closed when close is not set")
	}
	for name, settings := range map[string]map[string]string{
		"no project":   {},
		"a parent":     {"project": "../x"},
		"a query":      {"project": "acme/security?x=1"},
		"in the clear": {"project": "acme/security", "url": "http://gitlab.acme.example"},
	} {
		if _, err := New(settings, testToken); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if c, err := New(map[string]string{"project": "42", "url": "https://gitlab.acme.example/api/v4"}, testToken); err != nil ||
		c.base != "https://gitlab.acme.example" || c.projectPath() != "/api/v4/projects/42" {
		t.Errorf("%v %+v", err, c)
	}
}

func TestCheck(t *testing.T) {
	c, _ := testClient(t, nil)
	if err := c.Check(context.Background()); err != nil {
		t.Error(err)
	}
	c, _ = testClient(t, map[string]string{"project": "other/project"})
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "404 Project Not Found") {
		t.Errorf("%v", err)
	}
}
