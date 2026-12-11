// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import "testing"

// Every amass ai subcommand says what it does, for the shell's completion.
func TestEveryCommandHasHelp(t *testing.T) {
	list := Commands()
	if len(list) != len(operations) {
		t.Fatalf("%d commands for %d operations", len(list), len(operations))
	}
	for _, c := range list {
		if c[1] == "" {
			t.Errorf("amass ai %s has no help", c[0])
		}
	}
}
