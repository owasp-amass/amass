// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// Every listener is told of an organization a collector stored something
// about, a listener that was removed is not, and nothing is told of a
// session that ended.
func TestOrgEvidenceStoredTellsTheListeners(t *testing.T) {
	sess := plugintest.NewSession(t)
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	first, second := make(chan string, 4), make(chan string, 4)
	removeFirst := OnOrgEvidence(func(_ et.Session, o *dbt.Entity) { first <- o.ID })
	removeSecond := OnOrgEvidence(func(_ et.Session, o *dbt.Entity) { second <- o.ID })
	defer removeSecond()

	told := func(ch chan string) bool {
		select {
		case id := <-ch:
			return id == org.ID
		case <-time.After(2 * time.Second):
			return false
		}
	}
	quiet := func(ch chan string) bool {
		select {
		case <-ch:
			return false
		case <-time.After(100 * time.Millisecond):
			return true
		}
	}

	OrgEvidenceStored(sess, org)
	if !told(first) || !told(second) {
		t.Fatal("a listener was not told")
	}

	removeFirst()
	OrgEvidenceStored(sess, org)
	if !told(second) || !quiet(first) {
		t.Error("the listener that was removed was told, or the other was not")
	}

	OrgEvidenceStored(sess, nil)
	sess.Kill()
	OrgEvidenceStored(sess, org)
	if !quiet(second) {
		t.Error("a listener was told of no organization, or of a session that ended")
	}
}
