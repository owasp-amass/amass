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
	"time"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A drawing link serves the screenshot of a page as an image, named by the
// page's own evidence: the request gives an asset, and no file name it
// carries is read. A page without one, and a server with no folder of
// screenshots, answer 404.
func TestExploreScreenshot(t *testing.T) {
	dir := t.TempDir()
	name := "s4-" + strings.Repeat("ab", 32) + ".png"
	image := "\x89PNG\r\n\x1a\n" + "the rest of an image"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(image), 0o600); err != nil {
		t.Fatal(err)
	}

	g := graphtest.SampleGraph()
	g.Assets["page"] = graph.Asset{ID: "page", Type: "URL", Key: "https://www.acme.example/"}
	g.EvidenceByID = map[string][]graph.Evidence{
		"page": {graphtest.SimpleProp(semantics.ScreenshotProperty, name)},
		// a value no crawler writes names no file
		"b": {graphtest.SimpleProp(semantics.ScreenshotProperty, "../"+filepath.Base(dir)+"/"+name)},
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Now: func() time.Time { return now },
		Screenshots: func() string { return dir },
		Runner:      ai.ToolRunner{Graph: g, Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimPrefix(link, links.BaseURL)
	ask := func(l *VizLinks, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		l.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}

	rec := ask(links, http.MethodGet, base+"/api/screenshot?id=page")
	if rec.Code != http.StatusOK || rec.Body.String() != image {
		t.Fatalf("the page's screenshot = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	h := rec.Header()
	if h.Get("Content-Type") != "image/png" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Security-Policy") != screenshotPolicy {
		t.Errorf("the image's headers = %v", h)
	}

	// the page's details name it, for the explorer to ask for
	var detail struct {
		Screenshot struct {
			File string `json:"file"`
		} `json:"screenshot"`
	}
	rec = ask(links, http.MethodGet, base+"/api/asset?id=page")
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || detail.Screenshot.File != name {
		t.Errorf("the page's details name the screenshot %q (%v)", detail.Screenshot.File, err)
	}

	for _, path := range []string{"/api/screenshot?id=b", "/api/screenshot?id=c", "/api/screenshot?id=missing",
		"/api/screenshot", "/api/screenshot?id=page/../" + name, "/api/screenshot?file=" + name} {
		if rec := ask(links, http.MethodGet, base+path); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, rec.Code)
		}
	}
	if rec := ask(links, http.MethodPost, base+"/api/screenshot?id=page"); rec.Code == http.StatusOK {
		t.Errorf("a POST was answered with the image")
	}
	if rec := ask(links, http.MethodGet, "/viz/not-a-link/api/screenshot?id=page"); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown link = %d", rec.Code)
	}

	// no folder named: nothing is served
	bare := &VizLinks{BaseURL: links.BaseURL, Now: links.Now, Runner: links.Runner}
	link, err = bare.New("a", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	if rec := ask(bare, http.MethodGet, strings.TrimPrefix(link, bare.BaseURL)+"/api/screenshot?id=page"); rec.Code != http.StatusNotFound {
		t.Errorf("without a folder = %d", rec.Code)
	}
}
