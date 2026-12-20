// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package screenshot

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Only a regular file of a screenshot's name that begins as a PNG does is
// opened, at its start, and never one outside the folder.
func TestOpen(t *testing.T) {
	dir := t.TempDir()
	name := "s7-" + strings.Repeat("ab", 32) + ".png"
	image := signature + "the rest of an image"
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	has := func(dir, name string) bool {
		_, ok := Taken(dir, name)
		return ok
	}
	if has(dir, name) || has("", name) || has(filepath.Join(dir, "missing"), name) {
		t.Error("a screenshot was found where there is none")
	}
	write(filepath.Join(dir, name), "<html>not an image</html>")
	if has(dir, name) {
		t.Error("a file that is no PNG was taken for a screenshot")
	}
	write(filepath.Join(dir, name), image)
	f, info, err := Open(dir, name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = f.Close() }()
	if got, _ := io.ReadAll(f); string(got) != image || info.Size() != int64(len(image)) {
		t.Errorf("read %q (%d bytes), want the whole image", got, info.Size())
	}
	if at, ok := Taken(dir, name); !ok || !at.Equal(info.ModTime()) || time.Since(at) > time.Hour {
		t.Errorf("Taken = %v, %v, want when the file was written (%v)", at, ok, info.ModTime())
	}

	// names that are no screenshot's, among them paths out of the folder
	write(filepath.Join(dir, "other.png"), image)
	outside := filepath.Join(filepath.Dir(dir), name)
	write(outside, image)
	defer func() { _ = os.Remove(outside) }()
	for _, bad := range []string{"", "other.png", "../" + name, "sub/" + name, strings.ToUpper(name),
		name + ".bak", "s7-" + strings.Repeat("ab", 31) + ".png", filepath.Join(dir, name)} {
		if has(dir, bad) {
			t.Errorf("%q was opened", bad)
		}
	}

	// a folder of the name, and a link that leads out of the folder
	folder := "s8-" + strings.Repeat("cd", 32) + ".png"
	if err := os.Mkdir(filepath.Join(dir, folder), 0o700); err != nil {
		t.Fatal(err)
	}
	if has(dir, folder) {
		t.Error("a folder was taken for a screenshot")
	}
	link := "s9-" + strings.Repeat("ef", 32) + ".png"
	if err := os.Symlink(outside, filepath.Join(dir, link)); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if has(dir, link) {
		t.Error("a link out of the folder was followed")
	}
}
