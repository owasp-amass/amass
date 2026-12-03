// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/coord"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// applyAll gives the scope every record of the topic, as the session's follower
// would.
func applyAll(t *testing.T, s *Scope, topic *coord.Topic) {
	t.Helper()
	recs, err := topic.Read(0)
	if err != nil {
		t.Fatal(err)
	}
	s.Apply(recs)
}

// The workers of a job see the entries each adds, once, with the ones an
// admission added still standing as admitted; another job's entries and a
// worker's own are not applied again.
func TestScopeIsSharedByTheJobsWorkers(t *testing.T) {
	topic := &coord.Topic{Store: &coord.FakeStore{}, Name: "work"}
	a, b := New(nil).(*Scope), New(nil).(*Scope)
	other := New(nil).(*Scope)
	a.Replicate(topic, nil, "job", "a")
	b.Replicate(topic, nil, "job", "b")
	other.Replicate(topic, nil, "job-2", "c")

	if !a.AddDomain("Example.com") || !a.AddCIDR("192.0.2.0/24") || !a.AddASN(64500) {
		t.Fatal("the entries were not added")
	}
	if !a.Add(&oamreg.DomainRecord{Domain: "example.org"}) {
		t.Fatal("the domain record's entry was not added")
	}
	if !a.addEntry(&oamorg.Organization{ID: "acme", Name: "Acme Corporation"}, true, true) {
		t.Fatal("the admitted organization was not added")
	}
	other.AddDomain("unrelated.com")
	if n := len(topic.Store.(*coord.FakeStore).Records()); n != 6 {
		t.Fatalf("%d records, want one per new entry", n)
	}
	if a.AddDomain("example.com") {
		t.Fatal("an entry was added twice")
	}

	applyAll(t, b, topic)
	if got := b.Domains(); len(got) != 2 {
		t.Errorf("b has the domains %v", got)
	}
	if len(b.CIDRs()) != 1 || len(b.ASNs()) != 1 || len(b.Organizations()) != 1 {
		t.Errorf("b has %v, %v and %v", b.CIDRs(), b.ASNs(), b.Organizations())
	}
	if st := b.Standing(&oamorg.Organization{ID: "acme", Name: "Acme Corporation"}); st != et.StandingAdmitted {
		t.Errorf("the admitted organization stands %v for b", st)
	}
	if st := b.Standing(&oamdns.FQDN{Name: "www.example.com"}); st != et.InScope {
		t.Errorf("a name under a shared domain stands %v for b", st)
	}

	// a worker's own records and another job's are not applied
	applyAll(t, a, topic)
	if got := a.Domains(); len(got) != 2 {
		t.Errorf("a has the domains %v", got)
	}
	// b's new entries reach a, and b does not share what it applied
	b.AddDomain("example.net")
	applyAll(t, a, topic)
	if len(a.Domains()) != 3 {
		t.Errorf("a has the domains %v", a.Domains())
	}
	if n := len(topic.Store.(*coord.FakeStore).Records()); n != 7 {
		t.Errorf("%d records; applied entries were shared again", n)
	}
}

// The workers of a job share the candidates being examined: a mark one sets
// holds for the others, which queue what they held of the domain, and so
// does its end. A record given again, or an older one, changes nothing.
func TestExaminationsAreSharedByTheJobsWorkers(t *testing.T) {
	a, b, _, topic := workers()
	records := func() int { return len(topic.Store.(*coord.FakeStore).Records()) }
	apex := &dbt.Entity{ID: "1", Asset: &oamdns.FQDN{Name: "related-example.org"}}
	www := &dbt.Entity{ID: "2", Asset: &oamdns.FQDN{Name: "www.related-example.org"}}
	other := &dbt.Entity{ID: "3", Asset: &oamdns.FQDN{Name: "www.other-example.net"}}
	b.Hold(www)
	b.Hold(other)

	if !a.Examine(apex) {
		t.Fatal("a examines the candidate")
	}
	applyAll(t, b, topic)
	for _, e := range []*dbt.Entity{apex, www} {
		if st := b.Standing(e.Asset); st != et.StandingExamined {
			t.Errorf("%s stands %v for b", e.Asset.Key(), st)
		}
	}
	b.st.Lock()
	_, heldWWW := b.st.held[www.ID]
	_, heldOther := b.st.held[other.ID]
	b.st.Unlock()
	if heldWWW || !heldOther {
		t.Errorf("b still holds the candidate's name (%v) or released another domain's (%v)", heldWWW, !heldOther)
	}
	if b.Examine(apex) {
		t.Error("b examined a candidate the job examines already")
	}
	applyAll(t, a, topic)
	if n := records(); n != 1 {
		t.Fatalf("%d records, want the one mark", n)
	}

	// b ends the examination; a learns it, and a's older record given to b
	// again does not start it anew
	if !b.Unexamine("related-example.org") {
		t.Fatal("b ends the examination")
	}
	applyAll(t, a, topic)
	applyAll(t, b, topic)
	for name, s := range map[string]*Scope{"a": a, "b": b} {
		if st := s.Standing(apex.Asset); st == et.StandingExamined {
			t.Errorf("the candidate still stands examined for %s", name)
		}
	}
	if n := records(); n != 2 {
		t.Errorf("%d records, want the mark and its end", n)
	}

	// a candidate taken back for review is examined again, for both
	if !a.Examine(apex) {
		t.Fatal("a examines the candidate again")
	}
	applyAll(t, b, topic)
	if st := b.Standing(apex.Asset); st != et.StandingExamined {
		t.Errorf("the candidate examined again stands %v for b", st)
	}
}
