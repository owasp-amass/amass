// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

// A host of a shared web service, or a name below one, is found; another
// name of the same registered domain, or one that merely ends the same way,
// is not.
func TestSharedWebService(t *testing.T) {
	for host, want := range map[string]bool{
		"npc.collegeboard.org":   true,
		"NPC.CollegeBoard.org.":  true,
		"www.studentaid.gov":     true,
		"collegeboard.org":       false,
		"www.collegeboard.org":   false,
		"studentaid.gov.example": false,
		"":                       false,
	} {
		if e, ok := SharedWebService(host); ok != want || (ok && e.What == "") {
			t.Errorf("SharedWebService(%q) = %+v, %v", host, e, ok)
		}
	}
}
