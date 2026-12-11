// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
)

// The commands read from the usage are those its first line lists, each
// with its help.
func TestCommands(t *testing.T) {
	var names []string
	for _, c := range Commands() {
		names = append(names, c[0])
		if c[1] == "" {
			t.Errorf("%s has no help", c[0])
		}
	}
	if got := strings.Join(names, "|"); !strings.Contains(usage, "<"+got+">") {
		t.Errorf("commands %s are not those the usage lists", got)
	}
}
