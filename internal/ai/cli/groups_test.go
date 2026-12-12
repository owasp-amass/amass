// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// amass ai runs its own commands only: the lenses, the database scans and
// the review are amass lens, amass db and amass review.
func TestAIRunsOnlyItsOwnCommands(t *testing.T) {
	for _, name := range []string{"signals", "family", "approve", "dup-orgs"} {
		var out, errout bytes.Buffer
		err := Run(nil, &out, &errout, []string{name})
		if err == nil || !strings.Contains(err.Error(), "unknown operation") {
			t.Errorf("amass ai %s: %v", name, err)
		}
	}
}
