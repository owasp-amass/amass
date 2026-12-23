// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import "testing"

func TestMaskContacts(t *testing.T) {
	for in, want := range map[string]string{
		"contact jane.doe@example.com today":     "contact j***@example.com today",
		"email:hostmaster@utica.edu":             "email:h***@utica.edu",
		"+12125550134":                           "+*********34",
		"call (212) 555-0134 or 212-555-0178":    "call (***) ***-**34 or ***-***-**78",
		"weight +0.52 (12 of 40)":                "weight +0.52 (12 of 40)",
		"own-1234 for [6210] on 2026-12-22":      "own-1234 for [6210] on 2026-12-22",
		"192.0.2.10 and 203.0.113.0/24, AS64500": "192.0.2.10 and 203.0.113.0/24, AS64500",
	} {
		if got := MaskContacts(in); got != want {
			t.Errorf("MaskContacts(%q) = %q, want %q", in, got, want)
		}
	}
}
