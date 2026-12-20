// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/screenshot"
)

// The CROWler takes a screenshot of a Source's start page when its
// crawler.source_screenshot setting is on, and writes it to its image
// storage. Its API gives no image, only where one was written, so Amass
// reads the folder itself (options.crowler.images): the image of a site is
// looked for by the name the CROWler gives it, and the site's start page is
// marked with that name. Amass never writes to the folder.

// clockSlack is how far the clock that dated an image may be behind the
// engine's.
const clockSlack = time.Minute

// screenshotName returns the name the CROWler gives the image of a page of
// a Source: the Source's number and a hash of the page's address as the
// CROWler holds it.
func screenshotName(id uint64, pageURL string) string {
	sum := sha256.Sum256([]byte(pageURL + "-desktop"))
	return "s" + strconv.FormatUint(id, 10) + "-" + hex.EncodeToString(sum[:]) + ".png"
}

// screenshotOf returns the name of the image the CROWler took of a site's
// start page since the site was handed to it, when the folder dir holds it
// (screenshot.Taken). The address is tried as it was handed over and without
// its last slash. An image written before since is another crawl's, left by
// a CROWler whose database was started anew, and is not this one's. "" when
// there is none, or no folder is named.
func screenshotOf(dir string, id uint64, site string, since time.Time) string {
	for _, u := range []string{site, strings.TrimSuffix(site, "/")} {
		name := screenshotName(id, u)
		if at, ok := screenshot.Taken(dir, name); ok && !at.Before(since.Add(-clockSlack)) {
			return name
		}
	}
	return ""
}
