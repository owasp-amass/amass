// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func crowlerOf(t *testing.T, section any) *CROWlerSettings {
	t.Helper()
	c := NewConfig()
	c.Options = map[string]interface{}{CROWlerOption: section}
	if err := c.loadCROWlerSettings(c); err != nil {
		t.Fatalf("a crowler section failed the configuration: %v", err)
	}
	return c.CROWler
}

// options.crowler names the CROWler and its limits; the defaults apply to
// what is not set.
func TestCROWlerSettings(t *testing.T) {
	c := NewConfig()
	if err := c.loadCROWlerSettings(c); err != nil || c.CROWler != nil || c.CROWler.Usable() {
		t.Fatalf("unset: %+v, %v", c.CROWler, err)
	}

	set := crowlerOf(t, map[string]interface{}{"url": " https://crowler.example.com/ "})
	if !set.Usable() || set.URL != "https://crowler.example.com" || set.CROWlerWait() != DefaultCROWlerWait ||
		set.CROWlerSites() != 0 {
		t.Errorf("defaults: %+v", set)
	}

	// as YAML and as the JSON an engine is sent give the numbers
	for _, sites := range []any{4, float64(4)} {
		set = crowlerOf(t, map[string]interface{}{"url": "http://crowler-api:8080", "allow_http": true,
			"wait": "45m", "sites": sites})
		if !set.Usable() || set.CROWlerWait() != 45*time.Minute || set.CROWlerSites() != 4 {
			t.Errorf("sites %T: %+v", sites, set)
		}
	}

	set = crowlerOf(t, map[string]interface{}{"url": "https://crowler.example.com", "enabled": false})
	if set.Usable() || set.Problem != "" || !set.Off {
		t.Errorf("turned off: %+v", set)
	}

	// the folder the CROWler writes its screenshots to, as Amass sees it
	set = crowlerOf(t, map[string]interface{}{"url": "https://crowler.example.com",
		"images": " /amass-data/crowler/images "})
	if !set.Usable() || set.CROWlerImages() != "/amass-data/crowler/images" {
		t.Errorf("images: %+v", set)
	}
	// turned off, the screenshots already taken are still read
	set = crowlerOf(t, map[string]interface{}{"url": "https://crowler.example.com", "enabled": false,
		"images": "/amass-data/crowler/images"})
	if set.Usable() || set.CROWlerImages() == "" {
		t.Errorf("images of a CROWler turned off: %+v", set)
	}
	for _, bad := range []any{"", "  ", 7} {
		set = crowlerOf(t, map[string]interface{}{"url": "https://crowler.example.com", "images": bad})
		if set.Usable() || !strings.Contains(set.Problem, "images must be") || set.CROWlerImages() != "" {
			t.Errorf("images %v: %+v", bad, set)
		}
	}
	if (*CROWlerSettings)(nil).CROWlerImages() != "" {
		t.Error("no section names a folder")
	}

	// the settings reach an engine as they were read
	raw, err := json.Marshal(crowlerOf(t, map[string]interface{}{"url": "https://crowler.example.com", "wait": "2h"}))
	if err != nil {
		t.Fatal(err)
	}
	var back CROWlerSettings
	if err := json.Unmarshal(raw, &back); err != nil || !back.Usable() || back.CROWlerWait() != 2*time.Hour {
		t.Errorf("sent to an engine: %+v, %v", back, err)
	}
}

// A section that cannot be used never fails the configuration: it says why,
// and the built-in crawler crawls.
func TestCROWlerSettingsThatCannotBeUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		section any
		want    string
	}{
		"not a section":   {"https://crowler.example.com", "must hold settings"},
		"no url":          {map[string]interface{}{"wait": "30m"}, "url is not set"},
		"not a url":       {map[string]interface{}{"url": "crowler"}, "http or https address"},
		"account in url":  {map[string]interface{}{"url": "https://amass:pw@crowler.example.com"}, "no account"},
		"plain http":      {map[string]interface{}{"url": "http://crowler.example.com:8080"}, "allow_http: true"},
		"short wait":      {map[string]interface{}{"url": "https://crowler.example.com", "wait": "5s"}, "wait must be"},
		"wait not a time": {map[string]interface{}{"url": "https://crowler.example.com", "wait": 30}, "wait must be"},
		"too many sites":  {map[string]interface{}{"url": "https://crowler.example.com", "sites": 400}, "sites must be"},
		"a password":      {map[string]interface{}{"url": "https://crowler.example.com", "password": "x"}, "amass secrets set CROWler"},
		"a user name":     {map[string]interface{}{"url": "https://crowler.example.com", "username": "x"}, "amass secrets set CROWler"},
		"unknown setting": {map[string]interface{}{"url": "https://crowler.example.com", "depth": 3}, "unknown setting depth"},
		"enabled as text": {map[string]interface{}{"url": "https://crowler.example.com", "enabled": "no"}, "enabled must be"},
	} {
		set := crowlerOf(t, tc.section)
		if set == nil || set.Usable() || !strings.Contains(set.Problem, tc.want) {
			t.Errorf("%s: %+v, want a problem naming %q", name, set, tc.want)
		}
	}
}

// The folder of the CROWler's screenshots is read from the configuration
// file as it is now, so a server that started before the folder was named
// reads it all the same.
func TestCROWlerImagesOf(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := CROWlerImagesOf(file); got != "" {
		t.Errorf("a file that is not there names %q", got)
	}
	if got := CROWlerImagesOf(""); got != "" {
		t.Errorf("no file names %q", got)
	}
	write("options:\n  crowler:\n    url: \"http://crowler-api:8080\"\n    allow_http: true\n")
	if got := CROWlerImagesOf(file); got != "" {
		t.Errorf("a section without the setting names %q", got)
	}
	// named after the first read
	write("options:\n  crowler:\n    url: \"http://crowler-api:8080\"\n    allow_http: true\n    images: /crowler-images\n")
	if got := CROWlerImagesOf(file); got != "/crowler-images" {
		t.Errorf("CROWlerImagesOf = %q", got)
	}
	// a section that cannot be used, and a file that is not YAML, name none
	write("options:\n  crowler:\n    url: \"http://crowler-api:8080\"\n    images: /crowler-images\n")
	if got := CROWlerImagesOf(file); got != "" {
		t.Errorf("a section with a problem names %q", got)
	}
	write("options: [")
	if got := CROWlerImagesOf(file); got != "" {
		t.Errorf("a broken file names %q", got)
	}
}
