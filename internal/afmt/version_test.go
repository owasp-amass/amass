// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package afmt

import (
	"os"
	"regexp"
	"runtime/debug"
	"testing"
)

func TestBuildVersion(t *testing.T) {
	recorded := func(v string, ok bool) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}}, ok
		}
	}

	for _, tt := range []struct {
		name, linked, recorded string
		ok                     bool
		want                   string
	}{
		{"a release", "v6.0.0", "v5.1.4-0.20261226060000-0123456789ab", true, "v6.0.0"},
		{"go install at a tag", "", "v6.0.0", true, "v6.0.0"},
		{"a checkout", "", "v6.0.1-0.20261226060000-0123456789ab+dirty", true, "v6.0.1-0.20261226060000-0123456789ab+dirty"},
		{"no version control", "", "(devel)", true, "devel"},
		{"an empty version", "", "", true, "devel"},
		{"no build information", "", "v6.0.0", false, "devel"},
	} {
		if got := buildVersion(tt.linked, recorded(tt.recorded, tt.ok)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The linker sets no variable and says nothing when the path is wrong, as
// after a change of the module's path, and the release would name no version.
func TestReleasesSetTheVersion(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	path := regexp.MustCompile(`(?m)^module (\S+)`).FindSubmatch(mod)
	if path == nil {
		t.Fatal("go.mod names no module")
	}
	want := "-X " + string(path[1]) + "/internal/afmt.version="

	setting := regexp.MustCompile(`-X \S+?=`)
	for _, file := range []string{"../../.goreleaser.yaml", "../../Dockerfile"} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := setting.FindAllString(string(text), -1); len(got) != 1 || got[0] != want {
			t.Errorf("%s sets %q, want %q", file, got, want)
		}
	}
}
