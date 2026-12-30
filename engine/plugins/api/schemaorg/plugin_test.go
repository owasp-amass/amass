// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package schemaorg

import (
	"net/http"
	"testing"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"golang.org/x/time/rate"
)

// The homepage is read in an active run, and only of a domain in scope: the
// registration of a candidate left for review is stored too, and its
// homepage is somebody else's server.
func TestOnlyAHomepageInScopeIsRead(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	sess.Web().Reply("example.com/", http.StatusOK, uticaProductsHomepage)
	sess.Web().Reply("example.net/", http.StatusOK, uticaProductsHomepage)
	s := NewSchemaOrg().(*schemaorg)
	s.rlimit = rate.NewLimiter(rate.Inf, 1)
	h := &handler{name: s.name + "-Homepage-Handler", plugin: s}
	s.handler = h

	event := func(domain string) *et.Event {
		return &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{},
			Entity: sess.Asset(t, &oamreg.DomainRecord{Domain: domain, Name: domain, ID: "D-" + domain})}
	}
	for _, tc := range []struct {
		name   string
		domain string
		active bool
		asked  bool
	}{
		{"a passive run", "example.com", false, false},
		{"a domain outside the scope", "example.net", true, false},
		{"a domain in scope", "example.com", true, true},
	} {
		sess.Config().Active = tc.active
		before := len(sess.Web().Requests())
		if err := h.check(event(tc.domain)); err != nil {
			t.Fatal(err)
		}
		if got := sess.Web().Requests()[before:]; (len(got) > 0) != tc.asked {
			t.Errorf("%s: requests = %v, want asked %t", tc.name, got, tc.asked)
		}
	}
}
