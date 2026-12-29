// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/confighelp"
)

const webMainConfig = `# the main file
options:
  database: "postgres://acme:s3cret@db.example:5432/assetdb"
  # how fast
  probe_pace_ms: 300
`

// withConfig gives the fixture a configuration folder.
func (f *webFixture) withConfig() string {
	f.t.Helper()
	dir := f.t.TempDir()
	for name, content := range map[string]string{"config.yaml": webMainConfig,
		"quiet.yaml": "options:\n  probe_pace_ms: 5000\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.yaml")
	f.links.setConfigFile(path)
	f.op.Collect.ConfigFile = func(name string) (*config.Config, error) {
		return confighelp.Files{Current: path}.Load("", name)
	}
	return dir
}

func (f *webFixture) post(path string, body, out any) (int, string) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	f.links.ServeHTTP(rec, req)
	if out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code, rec.Body.String()
}

// A file is opened, changed and saved: its password never reaches the page,
// and is in the file again once saved, as are its comments.
func TestWebChangesAConfiguration(t *testing.T) {
	f := newWebFixture(t)
	dir := f.withConfig()
	link := f.link(true)

	var list webConfigList
	if code := f.get(link+"/api/config_files", &list); code != http.StatusOK || !list.CanSave || len(list.Files) != 2 {
		t.Fatalf("files = %d %+v", code, list)
	}
	var d confighelp.Draft
	if code := f.get(link+"/api/config", &d); code != http.StatusOK || d.Name != "config.yaml" || d.Error != "" ||
		strings.Contains(d.Content, "s3cret") || !strings.Contains(d.Content, "# how fast") || len(d.Lines) == 0 {
		t.Fatalf("config = %d %+v", code, d)
	}

	var now confighelp.Draft
	if code, body := f.post(link+"/api/config_edit", map[string]any{"name": d.Name, "content": d.Content, "edits": []any{
		map[string]any{"path": []string{"options", "probe_pace_ms"}, "value": 900}}}, &now); code != http.StatusOK ||
		!strings.Contains(now.Content, "probe_pace_ms: 900") || now.Error != "" {
		t.Fatalf("edit = %d %s", code, body)
	}

	save := map[string]any{"name": d.Name, "from": d.Name, "content": now.Content, "version": d.Version}
	var ans configSaveAnswer
	code, body := f.post(link+"/api/config_save", save, &ans)
	if code != http.StatusOK || ans.Confirm == "" || ans.Saved != nil || strings.Contains(body, "s3cret") ||
		!strings.Contains(ans.Changes, "+   probe_pace_ms: 900") || !strings.Contains(ans.Question, "in use") {
		t.Fatalf("the question = %d %s", code, body)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "config.yaml")); string(raw) != webMainConfig {
		t.Fatal("the file changed before the confirmation")
	}

	save["confirm"] = ans.Confirm
	var done configSaveAnswer
	if code, body := f.post(link+"/api/config_save", save, &done); code != http.StatusOK || done.Saved == nil ||
		strings.Contains(body, "s3cret") {
		t.Fatalf("save = %d %s", code, body)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if string(raw) != strings.Replace(webMainConfig, "300", "900", 1) {
		t.Errorf("saved:\n%s", raw)
	}
	// what was opened before the save cannot be saved over it
	delete(save, "confirm")
	if code, _ := f.post(link+"/api/config_save", save, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("an old draft was answered %d", code)
	}
}

// A password that is the only change is said, without either password,
// and saved: with its passwords hidden the file reads as it did.
func TestWebSavesAChangedPassword(t *testing.T) {
	f := newWebFixture(t)
	dir := f.withConfig()
	link := f.link(true)

	var d confighelp.Draft
	if code := f.get(link+"/api/config", &d); code != http.StatusOK || !strings.Contains(d.Content, ":***@") {
		t.Fatalf("config = %d %+v", code, d)
	}
	save := map[string]any{"name": d.Name, "from": d.Name, "version": d.Version,
		"content": strings.Replace(d.Content, ":***@", ":0ther@", 1)}
	var ans configSaveAnswer
	code, body := f.post(link+"/api/config_save", save, &ans)
	if code != http.StatusOK || ans.Confirm == "" || ans.Saved != nil ||
		!strings.Contains(ans.Changes, "the password in options.database changes") ||
		strings.Contains(body, "s3cret") || strings.Contains(body, "0ther") {
		t.Fatalf("the question = %d %s", code, body)
	}

	save["confirm"] = ans.Confirm
	var done configSaveAnswer
	if code, body := f.post(link+"/api/config_save", save, &done); code != http.StatusOK || done.Saved == nil {
		t.Fatalf("save = %d %s", code, body)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if string(raw) != strings.Replace(webMainConfig, "s3cret", "0ther", 1) {
		t.Errorf("saved:\n%s", raw)
	}
}

func TestWebCreatesAConfiguration(t *testing.T) {
	f := newWebFixture(t)
	dir := f.withConfig()
	link := f.link(true)

	var form struct {
		Groups   []confighelp.FormGroup
		Types    []string `json:"asset_types"`
		Examples []webConfigSample
	}
	if code := f.get(link+"/api/config_form", &form); code != http.StatusOK || len(form.Groups) == 0 ||
		len(form.Types) == 0 || len(form.Examples) < 2 {
		t.Fatalf("form = %d %+v", code, form)
	}
	for _, x := range form.Examples {
		var d confighelp.Draft
		if code := f.get(link+"/api/config?example="+x.Name, &d); code != http.StatusOK || d.Content == "" ||
			x.Title == "" || x.About == "" {
			t.Errorf("example %+v = %d %s", x, code, d.Error)
		}
	}
	if code := f.get(link+"/api/config?example=../resources.go", nil); code == http.StatusOK {
		t.Error("a file that is no example was served")
	}

	// a new file; the name is one of the folder's, and not taken
	content := "options:\n  probe_pace_ms: 2000\n"
	for _, name := range []string{"../out.yaml", "quiet.yaml", "x.txt"} {
		if code, _ := f.post(link+"/api/config_save", map[string]any{"name": name, "content": content}, nil); code !=
			http.StatusUnprocessableEntity {
			t.Errorf("a new file %s was answered %d", name, code)
		}
	}
	save := map[string]any{"name": "client-a.yaml", "content": content}
	var ans configSaveAnswer
	f.post(link+"/api/config_save", save, &ans)
	save["confirm"] = ans.Confirm
	if code, body := f.post(link+"/api/config_save", save, nil); code != http.StatusOK {
		t.Fatalf("save = %d %s", code, body)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "client-a.yaml")); string(raw) != content {
		t.Errorf("saved %q", raw)
	}
}

func TestWebReadOnlyLinkSavesNoConfiguration(t *testing.T) {
	f := newWebFixture(t)
	dir := f.withConfig()
	link := f.link(false)
	var list webConfigList
	if f.get(link+"/api/config_files", &list); list.CanSave || list.Reason == "" {
		t.Errorf("files = %+v", list)
	}
	if code, _ := f.post(link+"/api/config_save", map[string]any{"name": "a.yaml", "content": "active: true\n"},
		nil); code != http.StatusForbidden {
		t.Errorf("saving was answered %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.yaml")); err == nil {
		t.Error("a file was written")
	}
}

// A run is planned with a saved configuration by its name, and the plan
// says so; one that is not there is refused.
func TestWebPlansWithASavedConfiguration(t *testing.T) {
	f := newWebFixture(t)
	f.withConfig()
	link := f.link(true)
	args := map[string]any{"target": "owasp.org", "mode": "passive", "config_file": "missing.yaml"}
	if code, _, body := f.tool(link, ToolPlanEnumeration, args, ""); code == http.StatusOK {
		t.Errorf("a missing configuration was planned with: %s", body)
	}
	args["config_file"] = "quiet.yaml"
	code, ans, body := f.tool(link, ToolPlanEnumeration, args, "")
	if code != http.StatusOK || !strings.Contains(string(ans.Result), "quiet.yaml") {
		t.Fatalf("plan = %d %s", code, body)
	}
	var planned struct{ Plan struct{ ID string } }
	_ = json.Unmarshal(ans.Result, &planned)
	args["plan_id"] = planned.Plan.ID
	_, ans, _ = f.tool(link, ToolStartEnumeration, args, "")
	if !strings.Contains(ans.Question, "quiet.yaml") {
		t.Errorf("the question does not name the configuration: %s", ans.Question)
	}
}
