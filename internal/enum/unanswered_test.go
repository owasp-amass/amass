// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"strings"
	"testing"
)

func TestUnansweredNote(t *testing.T) {
	if got := unansweredNote(nil); got != "" {
		t.Errorf("with every source answering: %q", got)
	}
	if got := unansweredNote([]string{"HackerTarget", "crt.sh"}); !strings.Contains(got, "HackerTarget, crt.sh") {
		t.Errorf("note = %q", got)
	}
}
