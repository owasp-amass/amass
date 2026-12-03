// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// A session that finds the name asked about within the TTL reads the
// record an earlier session stored, and sends it on: the registration, and
// the registrant organization after it, reach every session. The record is
// found by its registration edge, so one stored before records were tagged
// with their source is read too.
func TestFQDNLookupReadsTheStoredRecordWithinTheTTL(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	p := NewWHOIS().(*whois)
	h := &fqdnLookup{name: p.name + "-FQDN-Handler", plugin: p}

	fq := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "example.com", Name: "example.com", ID: "D-example.com"})
	if _, err := support.Relate(sess.Ctx(), sess, fq, &general.SimpleRelation{Name: "registration"}, dr,
		p.source); err != nil {
		t.Fatal(err)
	}
	support.MarkAssetMonitored(sess, fq, p.source)

	disp := &plugintest.Dispatcher{}
	if err := h.check(&et.Event{Entity: fq, Session: sess, Dispatcher: disp}); err != nil {
		t.Fatal(err)
	}
	if names := disp.Names(); !slices.Contains(names, "example.com WHOIS domain record") {
		t.Errorf("dispatched %v; want the stored registration record", names)
	}
}
