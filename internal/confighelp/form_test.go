// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"gopkg.in/yaml.v3"
)

// Every setting of the catalog has one place on the page.
func TestFormShowsEverySetting(t *testing.T) {
	form, err := LoadForm()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	shown := map[string]int{}
	paths := map[string]bool{}
	for _, g := range form.Groups {
		if g.ID == "" || g.Title == "" || g.About == "" || g.Part == "" {
			t.Errorf("group %q is not described", g.ID)
		}
		for _, f := range g.Fields {
			if paths[f.Path] {
				t.Errorf("%s is shown twice", f.Path)
			}
			paths[f.Path] = true
			if f.Describe != "" {
				shown[f.Describe]++
			} else {
				shown[f.Path]++
			}
			for _, c := range f.Covers {
				shown[c]++
			}
		}
	}
	for _, p := range cat.Paths() {
		if shown[p] == 0 {
			t.Errorf("config_form.json has no place for %s", p)
		}
	}
}

// What the page writes for a setting is where Amass reads it: the catalog's
// example, written at the field's path, is accepted and changes what is
// loaded.
func TestFormWritesWhatAmassReads(t *testing.T) {
	form, err := LoadForm()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	load := func(content string) (*config.Config, error) {
		c := config.NewConfig()
		if err := c.LoadDraft(filepath.Join(dir, "config.yaml"), []byte(content)); err != nil {
			return nil, err
		}
		return c, c.CheckSettings()
	}
	for _, g := range form.Groups {
		for _, f := range g.Fields {
			var v any
			if f.Example == "" || yaml.Unmarshal([]byte(f.Example), &v) != nil || v == nil {
				continue
			}
			if f.Control == "file" || f.Control == "words" {
				continue // names a file, which must exist
			}
			// a list is written as one, and a part of a group as text
			switch f.Control {
			case "list", "numbers":
				if _, ok := v.([]any); !ok {
					v = []any{v}
				}
			case "rules":
				v = map[string]any{"default": v}
			case "parts":
				for k, part := range v.(map[string]any) {
					if _, ok := part.(bool); !ok {
						v.(map[string]any)[k] = fmt.Sprint(part)
					}
				}
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("%s: %v", f.Path, err)
			}
			out, err := ApplyEdits("", []Edit{{Path: f.path(), Value: raw}})
			if err != nil {
				t.Errorf("%s: %v", f.Path, err)
				continue
			}
			// one that needs another setting beside it says so
			if _, err := load(out); err != nil && !strings.Contains(err.Error(), "provider must be one of") {
				t.Errorf("%s = %s is not accepted: %v", f.Path, raw, err)
			}
		}
	}
}
