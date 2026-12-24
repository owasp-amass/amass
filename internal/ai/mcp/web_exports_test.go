// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestWebExportFile(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	link := f.link(false)
	var menu webExportMenu
	if code := f.get(link+"/api/exports", &menu); code != http.StatusOK || len(menu.Files) == 0 ||
		len(menu.Deliveries) != 0 {
		t.Fatalf("exports = %d %+v", code, menu)
	}
	var file webFile
	if code := f.get(link+"/api/export_file?name=inventory&subject=owasp.org&format=csv", &file); code !=
		http.StatusOK || file.File != "inventory.csv" || !strings.HasPrefix(file.Content, "schema,") ||
		file.Subject != "owasp.org" {
		t.Errorf("file = %d %+v", code, file)
	}
	var refused map[string]string
	for _, q := range []string{"name=inventory&subject=owasp.org&format=exe", "name=x&subject=owasp.org", "name=inventory"} {
		if code := f.get(link+"/api/export_file?"+q, &refused); code == http.StatusOK || refused["error"] == "" {
			t.Errorf("%s = %d %v", q, code, refused)
		}
	}
}

// Deliveries are previewed before they are confirmed, and are the
// operator's.
func TestWebDeliver(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	deliver := map[string]string{"subject": "owasp.org"}
	if code, _ := f.post(f.link(false)+"/api/deliver", deliver, nil); code != http.StatusForbidden {
		t.Errorf("a read-only link delivering was answered %d", code)
	}
	link := f.link(true)
	if code, body := f.post(link+"/api/deliver", deliver, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("delivering without any configured = %d %s", code, body)
	}

	dir := t.TempDir()
	f.op.Collect.Config = func() (*config.Config, error) {
		cfg := config.NewConfig()
		cfg.Options = map[string]any{"output_directory": dir,
			"export": map[string]any{"run": map[string]any{"findings": "splunk"}}}
		return cfg, nil
	}
	var menu webExportMenu
	if f.get(link+"/api/exports", &menu); len(menu.Deliveries) != 1 || menu.Deliveries[0] != "findings to splunk" {
		t.Errorf("deliveries = %+v", menu.Deliveries)
	}
	var ans webConfirmed
	if code, body := f.post(link+"/api/deliver", deliver, &ans); code != http.StatusOK || ans.Confirm == "" || ans.Done ||
		!strings.Contains(ans.Question, "owasp.org") || !strings.Contains(ans.Log, "previewed") {
		t.Fatalf("preview = %d %s", code, body)
	}
	// Splunk is not set up, so the confirmed delivery says it failed
	deliver["confirm"] = ans.Confirm
	var done webConfirmed
	if code, body := f.post(link+"/api/deliver", deliver, &done); code != http.StatusOK || !done.Done || !done.Failed ||
		strings.Contains(done.Log, "previewed") {
		t.Errorf("delivery = %d %s", code, body)
	}
}

func TestWebDataSources(t *testing.T) {
	f := newWebFixture(t)
	var refused map[string]string
	if code := f.get(f.link(false)+"/api/sources", &refused); code == http.StatusOK {
		t.Error("a read-only link lists the credentials")
	}
	link := f.link(true)
	const value = "not-a-real-key"
	if err := f.store.Put("client-a", "Shodan", "apikey", value, "test"); err != nil {
		t.Fatal(err)
	}
	from := func() []string {
		t.Helper()
		var list webSourceList
		if code := f.get(link+"/api/sources", &list); code != http.StatusOK || !list.CanAdd || len(list.Sources) != 2 {
			t.Fatalf("sources = %d %+v", code, list)
		}
		s := list.Sources[1]
		if s.Name != "Shodan" || s.Finds == "" || len(s.Needs) != 1 {
			t.Errorf("source = %+v", s)
		}
		return s.From
	}
	if got := from(); len(got) != 1 || got[0] != "client-a" {
		t.Errorf("Shodan has credentials from %v", got)
	}

	code, ans, body := f.tool(link, ToolDataSourceKey, map[string]any{"source": "Censys", "set": "client-a"}, "")
	if code != http.StatusOK || !strings.Contains(string(ans.Result), "/datasource-key/") {
		t.Errorf("a key page = %d %s", code, body)
	}

	remove := map[string]string{"source": "Shodan", "set": "client-a"}
	if code, _ := f.post(f.link(false)+"/api/key_remove", remove, nil); code != http.StatusForbidden {
		t.Errorf("a read-only link removing a key was answered %d", code)
	}
	var q webConfirmed
	if code, body := f.post(link+"/api/key_remove", remove, &q); code != http.StatusOK || q.Confirm == "" ||
		strings.Contains(body, value) || len(from()) != 1 {
		t.Fatalf("the question = %d %s", code, body)
	}
	remove["confirm"] = q.Confirm
	if code, body := f.post(link+"/api/key_remove", remove, nil); code != http.StatusOK || len(from()) != 0 {
		t.Errorf("removing = %d %s", code, body)
	}
	if code, _ := f.post(link+"/api/key_remove", remove, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("removing what is not there was answered %d", code)
	}
}

// Every data source that needs credentials says what it finds.
func TestDataSourceNotes(t *testing.T) {
	notes, err := sourceNotes()
	if err != nil {
		t.Fatal(err)
	}
	keyed := plugins.KeyedSources()
	for name := range keyed {
		if notes[name].Finds == "" {
			t.Errorf("data_source_keys.json lacks %s", name)
		}
	}
	for name := range notes {
		if _, ok := keyed[name]; !ok {
			t.Errorf("data_source_keys.json names %s, which needs no credentials", name)
		}
	}
}
