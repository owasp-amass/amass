// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"sync"

	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
)

// hearers are the functions told of news of one kind about a session.
type hearers[T any] struct {
	mu   sync.Mutex
	next int
	fns  map[int]func(et.Session, T)
}

// add registers fn and returns the function that removes it.
func (h *hearers[T]) add(fn func(et.Session, T)) (remove func()) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.fns == nil {
		h.fns = make(map[int]func(et.Session, T))
	}
	id := h.next
	h.next++
	h.fns[id] = fn

	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()

		delete(h.fns, id)
	}
}

// tell calls each registered function with the news, in a goroutine of its
// own, so that the caller does not wait for what a listener does with it.
// Nothing is told of a session that ended.
func (h *hearers[T]) tell(sess et.Session, news T) {
	if sess == nil || sess.Done() {
		return
	}

	h.mu.Lock()
	fns := make([]func(et.Session, T), 0, len(h.fns))
	for _, fn := range h.fns {
		fns = append(fns, fn)
	}
	h.mu.Unlock()

	for _, fn := range fns {
		go func() {
			defer Guard(sess, "a collector of evidence")
			fn(sess, news)
		}()
	}
}

// A collector that asks an outside source about an organization stores what
// it is answered minutes after the organization came by, and nothing it
// stores is an event that names the organization. The horizontal expansion
// scores an organization from what is stored about it, so the collector
// says when it has stored something (OrgEvidenceStored), and the expansion
// listens (OnOrgEvidence) and scores the organization again.
var orgEvidence hearers[*dbt.Entity]

// OnOrgEvidence registers fn to be told when a collector has stored
// something about an organization, and returns the function that removes it.
func OnOrgEvidence(fn func(sess et.Session, org *dbt.Entity)) (remove func()) {
	return orgEvidence.add(fn)
}

// OrgEvidenceStored tells the listeners that the session has stored
// something new about the organization. A collector calls it once it has
// stored what it was answered, not for each thing stored. Each listener is
// called in a goroutine of its own, so the collector does not wait for what
// the listener does with the news.
func OrgEvidenceStored(sess et.Session, org *dbt.Entity) {
	if org != nil {
		orgEvidence.tell(sess, org)
	}
}

// A handler that examines a candidate domain, one the horizontal expansion
// left for review, stores what a resolver or a name server answered about
// it, and nothing it stores is an event that names the organization the
// candidate is examined for. It says when it is done
// (CandidateEvidenceStored), and the expansion, which knows that
// organization, listens (OnCandidateEvidence) and scores it again, so that
// a confirmation admits the candidate when it is stored and not at the next
// scheduled run.
var candidateEvidence hearers[string]

// OnCandidateEvidence registers fn to be told when a handler has stored
// what it learned about a candidate domain, and returns the function that
// removes it.
func OnCandidateEvidence(fn func(sess et.Session, domain string)) (remove func()) {
	return candidateEvidence.add(fn)
}

// CandidateEvidenceStored tells the listeners that the session has stored
// something new about the candidate domain. A handler calls it once it has
// stored what it was answered. Each listener is called in a goroutine of
// its own.
func CandidateEvidenceStored(sess et.Session, domain string) {
	if domain != "" {
		candidateEvidence.tell(sess, domain)
	}
}
