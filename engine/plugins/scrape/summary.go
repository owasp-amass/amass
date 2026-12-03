// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"log/slog"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
)

// What came of one search of a site and what it gave, counted for the
// session's summary line.
const (
	searchWithNames = iota // searches that gave a name in scope
	searchNoNames          // searches served that gave no name in scope
	searchNotServed        // searches whose first page was not served
	searchPages            // pages served
	searchNames            // names in scope found
)

// searchKeys name each count in the summary line.
var searchKeys = []string{"with_names", "no_names", "not_served", "pages", "names"}

// newSearchSummary returns the tallies of a plugin that searches a site for
// names: one line when a session ends, so a run shows that the site was
// searched and what it gave. log is where the plugin keeps its logger.
func newSearchSummary(log **slog.Logger) *support.Tallies {
	return support.NewCountTallies("searches scraped", searchKeys, log)
}

// What came of asking for one autonomous system's prefixes, counted for the
// session's summary line.
const (
	prefixesAnswered  = iota // autonomous systems whose prefixes were read
	prefixesNotServed        // requests that were not served or not understood
	prefixesNetblocks        // prefixes read
)

// prefixKeys name each count in the summary line.
var prefixKeys = []string{"answered", "not_served", "netblocks"}

// newPrefixSummary returns the tallies of a plugin that fetches the
// prefixes autonomous systems announce.
func newPrefixSummary(log **slog.Logger) *support.Tallies {
	return support.NewCountTallies("autonomous system prefixes fetched", prefixKeys, log)
}
