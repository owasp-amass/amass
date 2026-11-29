// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// The SPF include tree is stored as found: each included domain's SPF record
// and its own spf_authorizes edges, with loops and self-references stopped,
// and a domain read within the TTL is not read again.
func TestSPFIncludeTree(t *testing.T) {
	sess, fake, p := dnsSession(t)
	fake.Add(t,
		`example.com. 300 IN TXT "v=spf1 include:_spf.example.com include:mail.provider.example -all"`,
		`_spf.example.com. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 include:_spf.example.com include:example.com -all"`,
		`mail.provider.example. 300 IN TXT "v=spf1 include:_nb.provider.example ~all"`,
		`mail.provider.example. 300 IN TXT "verification=abc123"`,
		`_nb.provider.example. 300 IN TXT "v=spf1 ip4:198.51.100.0/24 -all"`,
	)
	d := NewSubs(p)
	e := &et.Event{Session: sess}
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	d.storeSPFEdges(e, apex, "example.com")

	src := p.source
	if got := dnsTargets(t, sess, apex, relSPFAuthorizes, src); got != "_spf.example.com,mail.provider.example" {
		t.Errorf("example.com authorizes %q", got)
	}
	inc := sess.Asset(t, &oamdns.FQDN{Name: "_spf.example.com"})
	if got := dnsTargets(t, sess, inc, relSPFAuthorizes, src); got != "192.0.2.0/24,example.com" {
		t.Errorf("_spf.example.com authorizes %q", got)
	}
	provider := sess.Asset(t, &oamdns.FQDN{Name: "mail.provider.example"})
	if got := dnsTargets(t, sess, provider, relSPFAuthorizes, src); got != "_nb.provider.example" {
		t.Errorf("mail.provider.example authorizes %q", got)
	}
	nb := sess.Asset(t, &oamdns.FQDN{Name: "_nb.provider.example"})
	if got := dnsTargets(t, sess, nb, relSPFAuthorizes, src); got != "198.51.100.0/24" {
		t.Errorf("_nb.provider.example authorizes %q", got)
	}

	// only the SPF record of an included name is stored
	tags, err := sess.DB().FindEntityTags(context.Background(), provider, time.Time{}, "dns_record")
	if err != nil || len(tags) != 1 {
		t.Errorf("mail.provider.example records = %v, %v", tags, err)
	}

	// Within the TTL the included names are not asked for again.
	asked := 0
	for _, q := range fake.Queries() {
		if q == "TXT mail.provider.example." {
			asked++
		}
	}
	d.storeSPFEdges(e, apex, "example.com")
	again := 0
	for _, q := range fake.Queries() {
		if q == "TXT mail.provider.example." {
			again++
		}
	}
	if asked != 1 || again != asked {
		t.Errorf("mail.provider.example was asked for %d, then %d times", asked, again)
	}
}
