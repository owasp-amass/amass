// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// joinedWorld is a world where two neighbours of the focus are joined to
// one another, which the focus's own relations do not say.
func joinedWorld() *world {
	w := newWorld()
	w.edge("e4", "d1", "dns_record", "ip1")
	return w
}

// Two assets drawn by opening a third are drawn with the relation between
// them, without either being opened.
func TestNeighboursAreJoined(t *testing.T) {
	w := joinedWorld()
	p := open(t, w, "focus=d1")
	expectDrawn(p, 3, 3)
	if asked := askedIDs(w, "neighbors"); slices.Contains(asked, "d2") || slices.Contains(asked, "ip1") {
		t.Errorf("the neighbours asked for were of %v", asked)
	}
	p.noProblems()
}

// The same relation is drawn in 3D: it is there to be clicked.
func TestNeighboursAreJoinedInThreeD(t *testing.T) {
	w := joinedWorld()
	p := open3D(t, w)
	expectDrawn(p, 3, 3)
	p.selectLabel("d1")
	time.Sleep(2500 * time.Millisecond)
	clickRelation(p, "d2", "ip1", "dns_record")
	p.details().expectContains("www.acme.example")
	p.noProblems()
}

// Two relations of the same two assets bow apart in 3D, where one line would
// hide the other, and a relation alone is straight.
func TestThreeDParallelRelations(t *testing.T) {
	w := joinedWorld()
	w.edge("e5", "d1", "mentions", "d2")
	p := open3D(t, w)
	expectDrawn(p, 3, 4)
	p.waitFor(func() (bool, string) {
		n := p.loc("#graph3d").attr("data-bowed")
		return n == "2", fmt.Sprintf("%s relations bow apart, want 2", n)
	})
	p.noProblems()
}

// A reading of the relations that fails leaves the drawing as it was, and
// they are drawn with the next assets.
func TestNeighboursAreJoinedAfterAFailure(t *testing.T) {
	w := joinedWorld()
	failed := false
	w.answers["links"] = answerFunc(func(c *call, w *world) any {
		if !failed {
			failed = true
			return reply{500, obj{"error": "the database is busy"}}
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.links(c)
	})
	p := open(t, w, "focus=d1")
	expectDrawn(p, 3, 2)
	// the address by way of its relation to the focus
	p.details().role("button", "dns_record 198.51.100.7").first().click()
	p.details().loc("h2").expectText("dns_record")
	p.details().getText("198.51.100.7").first().click()
	p.details().loc("h2").expectText("198.51.100.7")
	p.details().role("button", "Bring in neighbours").first().click()
	expectDrawn(p, 4, 4)
}
