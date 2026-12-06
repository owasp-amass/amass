// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lookalike

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// A lookalike that a domain in scope sends its DMARC reports to is found
// as the organization's own; one that a domain outside the scope sends its
// reports to, or none, is not.
func TestReportsFromScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("acme.com")
	l := NewLookalikes().(*lookalikes)
	e := &et.Event{Session: sess}

	apex := sess.Asset(t, &oamdns.FQDN{Name: "acme.com"})
	stranger := sess.Asset(t, &oamdns.FQDN{Name: "stranger.example"})
	own := sess.Asset(t, &oamdns.FQDN{Name: "acme.net"})
	other := sess.Asset(t, &oamdns.FQDN{Name: "acme.org"})
	sess.Asset(t, &oamdns.FQDN{Name: "acme.biz"})
	sess.Edge(t, apex, &general.SimpleRelation{Name: "dmarc_reports_to"}, own)
	sess.Edge(t, stranger, &general.SimpleRelation{Name: "dmarc_reports_to"}, other)

	ctx := context.Background()
	if got := l.reportsFromScope(ctx, e, "acme.net"); got != "acme.com" {
		t.Errorf("acme.net receives the reports of %q, want acme.com", got)
	}
	for _, name := range []string{"acme.org", "acme.biz", "never-stored.example"} {
		if got := l.reportsFromScope(ctx, e, name); got != "" {
			t.Errorf("%s receives the reports of %q, want none in scope", name, got)
		}
	}
}
