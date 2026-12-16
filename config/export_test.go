// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportSettings(t *testing.T) {
	c := NewConfig()
	if c.ExportSettings("splunk") != nil {
		t.Fatal("a configuration without options.export describes a system")
	}
	c.Options[ExportOption] = map[string]interface{}{
		"splunk": map[string]interface{}{"url": " https://splunk.example:8088 ", "index": "security"},
	}
	if err := c.loadExportSettings(c); err != nil {
		t.Fatal(err)
	}
	s := c.ExportSettings("splunk")
	if len(s) != 2 || s["url"] != "https://splunk.example:8088" || s["index"] != "security" {
		t.Errorf("splunk: %v", s)
	}
	if c.ExportSettings("elastic") != nil {
		t.Error("a system the configuration does not describe has settings")
	}
}

func TestLoadExportSettingsRefusals(t *testing.T) {
	for want, bad := range map[string]interface{}{
		"object of systems":  "splunk",
		"object of settings": map[string]interface{}{"splunk": "https://splunk.example:8088"},
		"must be text":       map[string]interface{}{"splunk": map[string]interface{}{"index": 7}},
		"does not belong":    map[string]interface{}{"splunk": map[string]interface{}{"Token": "t"}},
	} {
		c := NewConfig()
		c.Options[ExportOption] = bad
		if err := c.loadExportSettings(c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// options.export.scope names the engagement's scope file: a path beside
// the configuration file unless it is absolute, and never an object.
func TestExportScope(t *testing.T) {
	c := NewConfig()
	if c.ExportScope() != "" {
		t.Fatal("a configuration without options.export names a scope file")
	}
	c.Filepath = filepath.Join("etc", "amass", "config.yaml")
	c.Options[ExportOption] = map[string]interface{}{
		"scope":  " scope.yaml ",
		"splunk": map[string]interface{}{"url": "https://splunk.example:8088"},
	}
	if err := c.loadExportSettings(c); err != nil {
		t.Fatal(err)
	}
	if got := c.ExportScope(); got != filepath.Join("etc", "amass", "scope.yaml") {
		t.Errorf("a scope file beside the configuration: %q", got)
	}
	if c.ExportSettings("scope") != nil || c.ExportSettings("splunk")["url"] == "" {
		t.Error("the scope file is read as a system, or a system is not read")
	}
	absolute, err := filepath.Abs(filepath.Join("srv", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c.Options[ExportOption] = map[string]interface{}{"scope": absolute}
	if got := c.ExportScope(); got != absolute {
		t.Errorf("an absolute scope file: %q", got)
	}
	c.Options[ExportOption] = map[string]interface{}{"scope": map[string]interface{}{"file": "scope.yaml"}}
	if err := c.loadExportSettings(c); err == nil || !strings.Contains(err.Error(), "the path of a scope file") {
		t.Errorf("a scope that is not a path: %v", err)
	}
}

// A server that runs for days reads the scope file's path from the
// configuration file each time: the one setting, beside the file, with
// the same refusals as when the whole configuration is loaded.
func TestExportScopeOf(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("scope:\n  domains:\n    - owasp.org\noptions:\n  export:\n    scope: scope.yaml\n    splunk:\n" +
		"      url: https://splunk.example:8088\n")
	if got, err := ExportScopeOf(file); err != nil || got != filepath.Join(dir, "scope.yaml") {
		t.Errorf("the scope file beside the configuration: %q, %v", got, err)
	}
	for name, text := range map[string]string{
		"no scope file":   "options:\n  export:\n    splunk:\n      url: https://splunk.example:8088\n",
		"no export":       "options:\n  ai:\n    models: {}\n",
		"no options":      "scope:\n  domains:\n    - owasp.org\n",
		"nothing at all":  "",
		"an empty scope":  "options:\n  export:\n    scope: \"\"\n",
		"options of null": "options:\n",
	} {
		write(text)
		if got, err := ExportScopeOf(file); err != nil || got != "" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	write("options:\n  export:\n    scope:\n      file: scope.yaml\n")
	if _, err := ExportScopeOf(file); err == nil || !strings.Contains(err.Error(), "the path of a scope file") {
		t.Errorf("a scope that is not a path: %v", err)
	}
	write("options:\n  export:\n    splunk:\n      token: abc\n")
	if _, err := ExportScopeOf(file); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("a secret in the configuration: %v", err)
	}
	write("options: [")
	if _, err := ExportScopeOf(file); err == nil {
		t.Error("a configuration that is not YAML was read")
	}
	if _, err := ExportScopeOf(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("a configuration that is not there was read")
	}
}

// options.export.run names what amass export run delivers: each export
// with a system or a list of them, in lower case and each once.
func TestExportRun(t *testing.T) {
	c := NewConfig()
	if r, err := c.ExportRun(); err != nil || len(r) != 0 {
		t.Fatalf("none named: %v, %v", r, err)
	}
	c.Options[ExportOption] = map[string]interface{}{
		"run":    map[string]interface{}{"alerts": []interface{}{"Slack", "soar, slack"}, "Findings": "splunk"},
		"splunk": map[string]interface{}{"url": "https://splunk.example:8088"},
	}
	if err := c.loadExportSettings(c); err != nil {
		t.Fatal(err)
	}
	r, err := c.ExportRun()
	if err != nil || strings.Join(r["alerts"], ",") != "slack,soar" || strings.Join(r["findings"], ",") != "splunk" {
		t.Errorf("run: %v, %v", r, err)
	}
	for want, bad := range map[string]interface{}{
		"object of exports": "alerts",
		"a list of systems": map[string]interface{}{"alerts": 3},
		"list systems by":   map[string]interface{}{"alerts": []interface{}{1}},
		"names no system":   map[string]interface{}{"alerts": " , "},
	} {
		c.Options[ExportOption] = map[string]interface{}{"run": bad}
		if err := c.loadExportSettings(c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
