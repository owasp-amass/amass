// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/screenshot"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A page's details name the screenshot it was last marked with that the
// folder holds, and the file opened for it is the one the page's own
// evidence names; a page marked with an image that is not there, or with a
// value that is no screenshot's name, has none.
func TestDetailNamesAPagesScreenshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	older := "s3-" + strings.Repeat("ab", 32) + ".png"
	newer := "s9-" + strings.Repeat("cd", 32) + ".png"
	gone := "s12-" + strings.Repeat("ef", 32) + ".png"
	image := func(body string) string { return "\x89PNG\r\n\x1a\n" + body }
	for name, body := range map[string]string{older: image("older"), newer: image("newer")} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// outside the folder, where a made-up value points
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "secret.png"), []byte(image("secret")), 0o600); err != nil {
		t.Fatal(err)
	}

	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mark := func(name string, at time.Time) graph.Evidence {
		ev := graphtest.SimpleProp(semantics.ScreenshotProperty, name)
		ev.CreatedAt, ev.LastSeen = at, at
		return ev
	}
	g := exploreGraph()
	g.Assets["page"] = graph.Asset{ID: "page", Type: "URL", Key: "page",
		Content: map[string]any{"url": "https://www.acme.example/"}}
	g.EvidenceByID["page"] = []graph.Evidence{mark(older, day), mark(newer, day.Add(48*time.Hour)),
		mark(gone, day.Add(72*time.Hour)), mark("../secret.png", day.Add(96*time.Hour)),
		graphtest.SimpleProp(semantics.GeneratorProperty, "WordPress 6.4")}
	g.Assets["bare"] = graph.Asset{ID: "bare", Type: "URL", Key: "bare",
		Content: map[string]any{"url": "https://www.acme.example/about"}}
	g.EvidenceByID["bare"] = []graph.Evidence{mark(gone, day), mark("../secret.png", day)}

	asked := 0
	e := Explorer{Graph: g, Screenshots: func() string { asked++; return dir }}
	d, err := e.Detail(ctx, "page")
	if err != nil {
		t.Fatal(err)
	}
	// taken when the file was written, whenever the page was marked with it
	if d.Screenshot == nil || d.Screenshot.File != newer || time.Since(d.Screenshot.Taken) > time.Hour {
		t.Fatalf("the page's screenshot = %+v, want %s, written just now", d.Screenshot, newer)
	}
	f, info, err := e.OpenScreenshot(ctx, "page")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if string(got) != image("newer") || info.Size() != int64(len(got)) {
		t.Errorf("the image opened is %q", got)
	}

	// nothing in the folder for the page, and an asset with no evidence
	for _, id := range []string{"bare", "dom", "", "missing"} {
		if d, err := e.Detail(ctx, id); err == nil && d.Screenshot != nil {
			t.Errorf("%q has the screenshot %+v", id, d.Screenshot)
		}
		if f, _, err := e.OpenScreenshot(ctx, id); err == nil {
			_ = f.Close()
			t.Errorf("a screenshot was opened for %q", id)
		} else if id == "bare" && !errors.Is(err, screenshot.ErrNone) {
			t.Errorf("OpenScreenshot(%q) = %v", id, err)
		}
	}

	// the folder is asked for a page that is marked, not for every asset
	asked = 0
	if _, err := e.Detail(ctx, "dom"); err != nil || asked != 0 {
		t.Errorf("an asset marked with no screenshot asked for the folder %d times (%v)", asked, err)
	}

	// a folder named while the server runs is read from then on
	var named string
	late := Explorer{Graph: g, Screenshots: func() string { return named }}
	if d, err := late.Detail(ctx, "page"); err != nil || d.Screenshot != nil {
		t.Errorf("before the folder is named: %+v, %v", d.Screenshot, err)
	}
	named = dir
	if d, err := late.Detail(ctx, "page"); err != nil || d.Screenshot == nil || d.Screenshot.File != newer {
		t.Errorf("once the folder is named: %+v, %v", d.Screenshot, err)
	}

	// no folder named: no page has one
	bare := Explorer{Graph: g}
	if d, err := bare.Detail(ctx, "page"); err != nil || d.Screenshot != nil {
		t.Errorf("without a folder: %+v, %v", d.Screenshot, err)
	}
	if _, _, err := bare.OpenScreenshot(ctx, "page"); !errors.Is(err, screenshot.ErrNone) {
		t.Errorf("without a folder: %v", err)
	}
}
