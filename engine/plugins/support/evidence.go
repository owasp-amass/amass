// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"sync"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
)

// A collector that asks an outside source about an organization stores what
// it is answered minutes after the organization came by, and nothing it
// stores is an event that names the organization. The horizontal expansion
// scores an organization from what is stored about it, so the collector
// says when it has stored something (OrgEvidenceStored), and the expansion
// listens (OnOrgEvidence) and scores the organization again.
var orgEvidence struct {
	mu        sync.Mutex
	next      int
	listeners map[int]func(et.Session, *dbt.Entity)
}

// OnOrgEvidence registers fn to be told when a collector has stored
// something about an organization, and returns the function that removes it.
func OnOrgEvidence(fn func(sess et.Session, org *dbt.Entity)) (remove func()) {
	orgEvidence.mu.Lock()
	defer orgEvidence.mu.Unlock()

	if orgEvidence.listeners == nil {
		orgEvidence.listeners = make(map[int]func(et.Session, *dbt.Entity))
	}
	id := orgEvidence.next
	orgEvidence.next++
	orgEvidence.listeners[id] = fn

	return func() {
		orgEvidence.mu.Lock()
		defer orgEvidence.mu.Unlock()

		delete(orgEvidence.listeners, id)
	}
}

// OrgEvidenceStored tells the listeners that the session has stored
// something new about the organization. A collector calls it once it has
// stored what it was answered, not for each thing stored. Each listener is
// called in a goroutine of its own, so the collector does not wait for what
// the listener does with the news.
func OrgEvidenceStored(sess et.Session, org *dbt.Entity) {
	if sess == nil || org == nil || sess.Done() {
		return
	}

	orgEvidence.mu.Lock()
	listeners := make([]func(et.Session, *dbt.Entity), 0, len(orgEvidence.listeners))
	for _, fn := range orgEvidence.listeners {
		listeners = append(listeners, fn)
	}
	orgEvidence.mu.Unlock()

	for _, fn := range listeners {
		go fn(sess, org)
	}
}
