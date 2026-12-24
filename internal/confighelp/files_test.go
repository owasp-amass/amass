// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/resources"
)

func saved(t *testing.T) Files {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"config.yaml": "# ours\noptions:\n  database: postgres://acme:s3cret@db.example:5432/assetdb\n",
		"quiet.yaml":  "options:\n  probe_pace_ms: 5000\n", "tools.yaml": "tools:\n  - name: x\n",
		"config.yaml.previous": "active: true\n", "notes.txt": "active: true\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Files{Current: filepath.Join(dir, "config.yaml")}
}

func TestSavedFilesAreListed(t *testing.T) {
	f := saved(t)
	list, err := f.List()
	if err != nil || len(list) != 2 || list[0].Name != "config.yaml" || !list[0].InUse || list[1].Name != "quiet.yaml" {
		t.Errorf("list = %+v, %v", list, err)
	}
	if !f.Writable() || (Files{}).Writable() {
		t.Error("whether the folder can be written is wrong")
	}
}

// A name is a file of the folder, never a way out of it.
func TestSavedFilesStayInTheFolder(t *testing.T) {
	f := saved(t)
	out := filepath.Join(t.TempDir(), "secret.yaml")
	if err := os.WriteFile(out, []byte("active: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(out, filepath.Join(filepath.Dir(f.Current), "link.yaml")); err == nil {
		if _, _, err := f.Read("link.yaml"); err == nil {
			t.Error("a link out of the folder was read")
		}
	}
	for _, name := range []string{"../secret.yaml", "/etc/passwd", "a/b.yaml", ".hidden.yaml", "x.txt", "", "config.yaml.previous"} {
		if _, _, err := f.Read(name); err == nil {
			t.Errorf("%q was read", name)
		}
		if err := f.Save(name, "active: true\n", ""); err == nil {
			t.Errorf("%q was written", name)
		}
	}
}

func TestSaveKeepsWhatWasThere(t *testing.T) {
	f := saved(t)
	was, version, err := f.Read("quiet.yaml")
	if err != nil {
		t.Fatal(err)
	}
	next := "options:\n  probe_pace_ms: 9000\n"
	if err := f.Save("quiet.yaml", next, version); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := f.Read("quiet.yaml"); got != next {
		t.Errorf("saved %q", got)
	}
	if kept, _ := os.ReadFile(filepath.Join(filepath.Dir(f.Current), "quiet.yaml.previous")); string(kept) != was {
		t.Errorf("kept %q", kept)
	}
	// changed since: left alone
	if err := f.Save("quiet.yaml", was, version); !errors.Is(err, ErrChanged) {
		t.Errorf("a file changed since was saved over: %v", err)
	}
	if err := f.Save("quiet.yaml", was, ""); err == nil {
		t.Error("a new file took the place of another")
	}
	if err := f.Save("new.yaml", "scope:\n  ports: [web]\n", ""); err == nil {
		t.Error("a file Amass would refuse was saved")
	}
	if err := f.Save("new.yaml", next, ""); err != nil {
		t.Error(err)
	}
}

func TestLoadASavedFileForARun(t *testing.T) {
	f := saved(t)
	cfg, err := f.Load("", "quiet.yaml")
	if err != nil || len(cfg.GraphDBs) == 0 || cfg.GraphDBs[0].Host != "db.example" {
		t.Fatalf("loaded %+v, %v", cfg, err)
	}
	if _, err := f.Load("", "missing.yaml"); err == nil {
		t.Error("a missing file was loaded")
	}
}

func TestDraftSaysWhatItHolds(t *testing.T) {
	d := saved(t).Draft("config.yaml", written)
	if d.Error == "" || !strings.Contains(d.Error, "a.txt") {
		t.Errorf("a missing word list is %q", d.Error)
	}
	if len(d.Lines) == 0 || d.Lines[0].Path[0] != "seed" || d.Lines[0].From != 2 {
		t.Errorf("lines %+v", d.Lines)
	}
	if d := saved(t).Draft("", "options: [x\n"); d.Error == "" {
		t.Error("a broken draft is accepted")
	}
	if d := saved(t).Draft("", "# nothing\n"); d.Error != "" || len(d.Values.(map[string]any)) != 0 {
		t.Errorf("an empty draft is %+v", d)
	}
}

// A misspelled setting is named; one of the examples Amass ships has none.
func TestDraftNamesUnknownSettings(t *testing.T) {
	f := saved(t)
	said := func(content string) string {
		return strings.Join(f.Draft("", content).Warnings, "\n")
	}
	got := said("options:\n  probe_pace: 1\n  probe_pace_ms: 1\n  bruteforce:\n    enabled: true\n  crawl:\n    depth: 2\n")
	if !strings.HasSuffix(got, "passes over them: options.probe_pace, options.crawl") {
		t.Errorf("warnings: %s", got)
	}
	names, err := resources.Examples()
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	for _, name := range names {
		raw, err := resources.GetResourceFileData("examples/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if got := said(string(raw)); strings.Contains(got, "does not know") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestExcerptShowsTheChanges(t *testing.T) {
	was := "a: 1\nb: 1\nc: 1\nd: 1\ne: 1\nf: 1\ng: 1\n"
	got := Excerpt(Diff(was, strings.Replace(was, "d: 1", "d: 2", 1)))
	if got != "  b: 1\n  c: 1\n- d: 1\n+ d: 2\n  e: 1\n  f: 1\n…" {
		t.Errorf("excerpt:\n%s", got)
	}
	if got := Excerpt(Diff(was, was)); got != "" {
		t.Errorf("no change is %q", got)
	}
}
