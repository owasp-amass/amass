// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"net/http"
)

// screenshotPolicy is the content policy a screenshot is served under.
const screenshotPolicy = "default-src 'none'; img-src 'self'"

// serveScreenshot answers the explorer's request for the image a browser
// took of a crawled page: the PNG file the page's own evidence names, read
// from the folder of screenshots. The request names an asset, never a file.
// It answers 404 when the page has none, with nothing said of why.
func (v *VizLinks) serveScreenshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "not allowed", http.StatusForbidden)
		return
	}
	h := w.Header()
	// nothing but the image itself, which a browser asked to show it alone
	// draws as a page of its own
	h.Set("Content-Security-Policy", screenshotPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	if v.Runner.Graph == nil {
		http.Error(w, "no screenshot", http.StatusNotFound)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), exploreTimeout)
	defer cancel()
	f, info, err := v.explorer().OpenScreenshot(ctx, r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "no screenshot", http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()

	// the link is the reader's own, and the image may change between runs
	h.Set("Content-Type", "image/png")
	h.Set("Cache-Control", "private, max-age=300")
	http.ServeContent(w, r, "", info.ModTime(), f)
}
