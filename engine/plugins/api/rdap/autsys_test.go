// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"testing"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// A response with no dates, or only one of them, as some registries answer,
// is stored with those it has.
func TestAutsysStoreKeepsResponsesWithoutDates(t *testing.T) {
	sess := plugintest.NewSession(t)
	as := &autsys{name: "RDAP-Autsys-Handler", plugin: NewRDAP().(*rdapPlugin)}
	registered := rdap.Event{Action: "registration", Date: "2001-02-03T04:05:06Z"}

	for name, tc := range map[string]struct {
		number int
		handle string
		events []rdap.Event
	}{
		"no dates":            {64500, "AS64500", nil},
		"no last-changed one": {64501, "AS64501", []rdap.Event{registered}},
	} {
		asset := sess.Asset(t, &network.AutonomousSystem{Number: tc.number})
		stored := as.store(&et.Event{Session: sess}, &rdap.Autnum{Handle: tc.handle, Name: "EXAMPLE-NET",
			Events: tc.events}, asset)
		if stored == nil {
			t.Errorf("%s: the response was not stored", name)
			continue
		}
		rec := stored.Asset.(*oamreg.AutnumRecord)
		if rec.Handle != tc.handle || (rec.CreatedDate != "") != (len(tc.events) > 0) || rec.UpdatedDate != "" {
			t.Errorf("%s: record = %+v", name, rec)
		}
		if got := outgoing(t, sess, asset, "registration"); len(got) != 1 || got[0].ID != stored.ID {
			t.Errorf("%s: the autonomous system's registrations = %v", name, got)
		}
	}
}
