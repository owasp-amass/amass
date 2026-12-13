// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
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
