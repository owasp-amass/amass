// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strings"
	"testing"
)

// pagePNG is a small image, as a browser's screenshot of a page is one.
func pagePNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 64, 160))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	img.Set(3, 3, color.RGBA{R: 0x20, G: 0x40, B: 0x80, A: 0xff})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A crawled page's details show the screenshot a browser took of it: the
// image, asked of the server by the page's ID, when it was taken, and a link
// that opens the whole image in a new tab. An asset without one has no such
// block.
func TestPageDetailsShowItsScreenshot(t *testing.T) {
	w := newWorld()
	w.setNode("u1", "URL", "https://www.acme.example/")
	w.edge("e9", "u1", "domain", "d2")
	w.screenshots["u1"] = pagePNG(t)
	p := open(t, w, "focus=u1")

	box := p.details().loc(".screenshot").first()
	box.expectContains("Screenshot")
	box.expectContains("Taken ")
	img := box.loc("img").first()
	img.expectAttr("alt", "Screenshot of https://www.acme.example/")
	// the image is the server's, read and drawn
	p.waitFor(func() (bool, string) {
		var width float64
		img.prop("naturalWidth", &width)
		return width == 64, "the screenshot was not drawn"
	})
	src := img.attr("src")
	if !strings.Contains(src, "/api/screenshot?id=u1&v=s1-") {
		t.Errorf("the image is asked for at %q", src)
	}
	if !slices.Contains(askedIDs(w, "screenshot"), "u1") {
		t.Errorf("the server was asked for the screenshots of %v", askedIDs(w, "screenshot"))
	}
	link := box.loc("a").first()
	link.expectAttr("href", src)
	link.expectAttr("target", "_blank")
	link.expectAttr("rel", "noopener noreferrer")

	// an asset no browser took an image of has no such block
	p.load("focus=d1")
	p.details().loc(".screenshot").expectCount(0)
	if slices.Contains(askedIDs(w, "screenshot"), "d1") {
		t.Error("a screenshot was asked for of an asset that has none")
	}
	p.noProblems()
}

// A screenshot the server no longer has leaves no broken frame in the
// details.
func TestPageDetailsWithoutTheImage(t *testing.T) {
	w := newWorld()
	w.setNode("u1", "URL", "https://www.acme.example/")
	w.edge("e9", "u1", "domain", "d2")
	// the details name one; the server has none to give
	w.screenshots["u1"] = nil
	p := open(t, w, "focus=u1")
	p.waitFor(func() (bool, string) {
		return slices.Contains(askedIDs(w, "screenshot"), "u1"), "the screenshot was not asked for"
	})
	p.details().loc(".screenshot").expectCount(0)
	p.details().expectContains("Properties")
}
