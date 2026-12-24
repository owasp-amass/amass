// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"strings"
	"testing"
)

// Every signal a proposal can rest on is said in plain words, and no words
// are left of a signal that is gone.
func TestEverySignalHasItsWords(t *testing.T) {
	known := map[string]bool{}
	for _, s := range slices.Concat(OwnershipSignals(), HorizontalSignals(), InfrastructureSignals(),
		DuplicateSignals()) {
		known[s.ID] = true
		w, ok := WordsOf(s.ID, "Acme", "acme.example")
		if !ok || w.Says == "" || w.Doubt == "" {
			t.Errorf("signal %s has no words in signal_words.json", s.ID)
		}
	}
	for id, w := range loadSignalWords() {
		if !known[id] {
			t.Errorf("signal_words.json: %s is no signal", id)
		}
		for _, text := range []string{w.Says, w.Doubt} {
			if !strings.HasSuffix(text, ".") || len(text) > 160 {
				t.Errorf("%s: %q is not one short sentence", id, text)
			}
			if left := strings.NewReplacer("{org}", "", "{asset}", "").Replace(text); strings.ContainsAny(left, "{}") {
				t.Errorf("%s: %q names something else than {org} and {asset}", id, text)
			}
		}
	}
	if w, _ := WordsOf("allowed-origin", "Acme", "acme.example"); !strings.HasPrefix(w.Says,
		"Acme's website lets pages on acme.example ") {
		t.Errorf("says = %q", w.Says)
	}
}
