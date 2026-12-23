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

// "X-as-Y" names what was stored as what: the check that finds people stored
// as organizations is people-as-orgs, as its help says.
func TestStoredAsCommandsRunWhatTheyName(t *testing.T) {
	for command, operation := range map[string]string{
		"people-as-orgs": "person-named", // an organization that is a person's name
		"orgs-as-people": "org-named",    // a person that is an organization's name
	} {
		if dbOps[command] != operation {
			t.Errorf("amass db %s runs %s, want %s", command, dbOps[command], operation)
		}
	}
}
