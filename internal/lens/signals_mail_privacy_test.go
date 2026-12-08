// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "testing"

// A privacy service's mailbox domain stands in for the registrant's own and
// is never an owner's mail domain; an organization's own domain is.
func TestPrivateMailDomain(t *testing.T) {
	for dom, want := range map[string]bool{
		"maskeddetails.example":  true,
		"domainsbyproxy.example": true,
		"acme.example":           false,
		"utica.edu":              false,
	} {
		if got := privateMailDomain(dom); got != want {
			t.Errorf("privateMailDomain(%q) = %v, want %v", dom, got, want)
		}
	}
}
