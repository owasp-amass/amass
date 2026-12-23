// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"time"
)

// ProposalPage chooses which proposals a listing shows. The zero value shows
// them all.
type ProposalPage struct {
	// Keep, when set, keeps only the proposals raised, or the decisions made,
	// at a time it accepts; What names what it keeps, for the listing.
	Keep func(time.Time) bool
	What string
	// Origin, when set, says what a proposal raised at a time came from, such
	// as the enumeration then running, or "".
	Origin func(time.Time) string
	// Offset is how many are skipped, and Limit how many are shown at most;
	// 0 shows them all.
	Offset, Limit int
}

// keeps reports whether a proposal of the time given is listed.
func (p ProposalPage) keeps(at time.Time) bool { return p.Keep == nil || p.Keep(at) }

// span is the page's part of n listed items: from start up to end.
func (p ProposalPage) span(n int) (start, end int) {
	start, end = min(max(p.Offset, 0), n), n
	if p.Limit > 0 {
		end = min(start+p.Limit, n)
	}
	return start, end
}

// rest says what of n items the page leaves out, and how to see it, or "".
func (p ProposalPage) rest(n int) string {
	start, end := p.span(n)
	switch {
	case end < n:
		return fmt.Sprintf("Shown: %d to %d of %d. For the next, offset %d.", start+1, end, n, end)
	case start > 0:
		return fmt.Sprintf("Shown: %d to %d of %d.", min(start+1, n), n, n)
	}
	return ""
}

// scope words what the page keeps, to follow a count: " from X", or "".
func (p ProposalPage) scope() string {
	if p.Keep == nil || p.What == "" {
		return ""
	}
	return " from " + p.What
}

// origin is what a proposal of the time given came from, or "".
func (p ProposalPage) origin(at time.Time) string {
	if p.Origin == nil || at.IsZero() {
		return ""
	}
	return p.Origin(at)
}
