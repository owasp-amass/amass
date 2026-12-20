// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The image of a site's start page is found by the name the CROWler gives
// it, for the address as handed over or without its last slash; only what
// the folder holds as a screenshot is taken for one, and only an image
// written since the site was handed over.
func TestScreenshotOf(t *testing.T) {
	const site = "https://www.example.com/"
	// the CROWler's own naming: s<source>-<sha256 of the address and
	// "-desktop">.png, worked out apart from this code
	const want = "s7-680855ae9bee767f8049534f1ccffb45f9fd072f7adcf19c7d228deafc26fd4c.png"
	name := screenshotName(7, site)
	if name != want {
		t.Fatalf("screenshotName = %q, want %q", name, want)
	}
	if screenshotName(8, site) == name || screenshotName(7, "https://www.example.com") == name {
		t.Error("another Source or another address has the same name")
	}

	dir := t.TempDir()
	since := time.Now()
	if got := screenshotOf(dir, 7, site, since); got != "" {
		t.Errorf("an empty folder gave %q", got)
	}
	if got := screenshotOf("", 7, site, since); got != "" {
		t.Errorf("no folder gave %q", got)
	}
	png := []byte("\x89PNG\r\n\x1a\n" + "the rest of an image")
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a file that is no PNG, and a folder of the name, are not taken
	write(name, []byte("<html>not an image</html>"))
	if got := screenshotOf(dir, 7, site, since); got != "" {
		t.Errorf("a file that is no PNG gave %q", got)
	}
	write(name, png)
	if got := screenshotOf(dir, 7, site, since); got != name {
		t.Errorf("screenshotOf = %q, want %q", got, name)
	}
	// the address as the CROWler may hold it, without its last slash
	bare := screenshotName(9, "https://www.example.com")
	write(bare, png)
	if got := screenshotOf(dir, 9, site, since); got != bare {
		t.Errorf("screenshotOf without the slash = %q, want %q", got, bare)
	}
	// an image another crawl left behind is not this crawl's
	if got := screenshotOf(dir, 7, site, since.Add(time.Hour)); got != "" {
		t.Errorf("an image written before the site was handed over gave %q", got)
	}
	if err := os.Mkdir(filepath.Join(dir, screenshotName(10, site)), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := screenshotOf(dir, 10, site, since); got != "" {
		t.Errorf("a folder gave %q", got)
	}
}
