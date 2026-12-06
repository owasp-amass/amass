// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lookalike

import (
	"testing"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
)

func TestPageHelpers(t *testing.T) {
	for host, want := range map[string]bool{"owasp.org": true, "www.owasp.org": true, "WWW.OWASP.ORG.": true,
		"notowasp.org": false, "owasp.org.example": false} {
		if within(host, "owasp.org") != want {
			t.Errorf("within(%q) = %v", host, !want)
		}
	}

	if hasClone([]string{fingerprint.Title}) || hasClone(nil) {
		t.Error("a shared title alone marked a likely clone")
	}
	for _, kind := range []string{fingerprint.AnalyticsID, fingerprint.FaviconMMH3, fingerprint.BodySHA256} {
		if !hasClone([]string{fingerprint.Title, kind}) {
			t.Errorf("a shared %s did not mark a likely clone", kind)
		}
	}

	if got := appendFavicon(nil, ""); len(got) != 0 {
		t.Errorf("an empty icon gave %v", got)
	}
	got := appendFavicon(nil, "\x00\x00\x01\x00icon bytes")
	if len(got) != 1 || got[0].Name != fingerprint.FaviconMMH3 || got[0].Value == "" {
		t.Errorf("an icon gave %v", got)
	}
}
