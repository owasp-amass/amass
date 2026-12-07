// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/internal/graph"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// A CAA record's account URI and a DKIM key's digest are stored beside the
// records they come from; other records add nothing.
func TestStoreNormalizedValues(t *testing.T) {
	sess, _, _ := dnsSession(t)
	ctx := context.Background()
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	key := strings.Repeat("MIGfMA0GCSqGSIb3DQEBAQUAA4GN", 3)

	for _, rr := range []string{
		`example.com. 300 IN CAA 0 issue "letsencrypt.org; accounturi=https://acme.example/acct/7"`,
		`example.com. 300 IN CAA 0 iodef "mailto:security@example.com"`,
		`example.com. 300 IN TXT "v=DKIM1; k=rsa; p=` + key + `"`,
		`example.com. 300 IN TXT "v=spf1 -all"`,
	} {
		record, err := dns.NewRR(rr)
		if err != nil {
			t.Fatal(err)
		}
		data := ""
		switch r := record.(type) {
		case *dns.CAA:
			data = caaData(r)
		case *dns.TXT:
			data = txtData(r)
		}
		if err := storeRecordProperty(ctx, sess, apex, record, data, nil); err != nil {
			t.Fatal(err)
		}
	}

	got := map[string][]string{}
	tags, _ := sess.DB().FindEntityTags(ctx, apex, time.Time{})
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SimpleProperty); ok {
			got[p.PropertyName] = append(got[p.PropertyName], p.PropertyValue)
		}
	}
	if v := got[graph.CAAAccountProperty]; len(v) != 1 || v[0] != "https://acme.example/acct/7" {
		t.Errorf("caa_account = %v", v)
	}
	if v := got[graph.DKIMKeyProperty]; len(v) != 1 || v[0] != graph.DKIMKeyDigest(key) {
		t.Errorf("dkim_key = %v", v)
	}
}
