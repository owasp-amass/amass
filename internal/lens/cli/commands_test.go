// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import "testing"

// Every lens, db and review command says what it does, for the shell's
// completion.
func TestEveryCommandHasHelp(t *testing.T) {
	for _, group := range []string{"lens", "db", "review"} {
		list := Commands(group)
		if len(list) == 0 {
			t.Errorf("amass %s has no commands", group)
		}
		for _, c := range list {
			if c[1] == "" {
				t.Errorf("amass %s %s has no help", group, c[0])
			}
		}
	}
	if Commands("nope") != nil {
		t.Error("an unknown group has commands")
	}
}
