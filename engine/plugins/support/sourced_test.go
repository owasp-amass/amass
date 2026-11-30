// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

func TestSourced(t *testing.T) {
	sess := plugintest.NewSession(t)
	srcA := &et.Source{Name: "SourceA", Confidence: 90}
	srcB := &et.Source{Name: "SourceB", Confidence: 80}

	ctx := context.Background()
	from := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	to := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	edge := Link(ctx, sess, from, "node", to, srcA)
	if edge == nil {
		t.Fatal("the edge was not created")
	}

	if !Sourced(ctx, sess, edge, time.Time{}, srcA) {
		t.Error("the source that created the edge does not vouch for it")
	}
	if Sourced(ctx, sess, edge, time.Time{}, srcB) {
		t.Error("another source vouches for the edge")
	}
	if Sourced(ctx, sess, edge, time.Time{}, nil) || Sourced(ctx, sess, nil, time.Time{}, srcA) {
		t.Error("a missing source or edge is vouched for")
	}
}

func TestStoredFindings(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	src := &et.Source{Name: "SourceA", Confidence: 90}
	other := &et.Source{Name: "SourceB", Confidence: 80}

	ctx := context.Background()
	cr := sess.Asset(t, &contact.ContactRecord{DiscoveredAt: "https://example.com/contact"})
	email := sess.Asset(t, &oamgen.Identifier{UniqueID: "email:a@example.com", ID: "a@example.com", Type: oamgen.EmailAddress})
	phone := sess.Asset(t, &contact.Phone{Raw: "+1 555 0100", E164: "+15550100", Type: contact.PhoneTypeRegular})
	url := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	Link(ctx, sess, cr, "id", email, src)
	Link(ctx, sess, cr, "phone", phone, other)
	Link(ctx, sess, cr, "url", url, src) // not a label of the matched types

	e := &et.Event{Entity: cr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	m, err := sess.Config().CheckTransformations(string(oam.ContactRecord), string(oam.Identifier), string(oam.Phone))
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string][]string{
		string(oam.Identifier): {"id"},
		string(oam.Phone):      {"phone"},
	}

	// Only the edge the source vouched for.
	got := StoredFindings(e, cr, "ContactRecord", "Test", m, labels, src)
	if len(got) != 1 || got[0].To.ID != email.ID || got[0].FromName != "ContactRecord" || got[0].ToName != "email:a@example.com" {
		t.Fatalf("findings = %+v", got)
	}

	// Without a source, every source's edges with the labels.
	if got := StoredFindings(e, cr, "ContactRecord", "Test", m, labels, nil); len(got) != 2 {
		t.Errorf("findings from any source = %+v", got)
	}

	// A type the configuration does not match contributes no labels.
	m, err = sess.Config().CheckTransformations(string(oam.ContactRecord), string(oam.Phone))
	if err != nil {
		t.Fatal(err)
	}
	if got := StoredFindings(e, cr, "ContactRecord", "Test", m, map[string][]string{
		string(oam.Identifier): {"id"},
	}, src); len(got) != 0 {
		t.Errorf("findings for an unmatched type = %+v", got)
	}
}

// A relation and source the session wrote within writtenFor are not written
// again; after it they are.
func TestRepeatWritesSkipped(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "SourceA", Confidence: 90}
	now := time.Now()
	writtenNow = func() time.Time { return now }
	defer func() { writtenNow = time.Now }()

	ctx := context.Background()
	from := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	to := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	first := Link(ctx, sess, from, "node", to, src)
	if first == nil {
		t.Fatal("the edge was not created")
	}

	// the stored source goes away; a repeat within the window does not write it back
	tags, _ := sess.DB().FindEdgeTags(ctx, first, time.Time{}, src.Name)
	for _, tag := range tags {
		_ = sess.DB().DeleteEdgeTag(ctx, tag.ID)
	}
	if again := Link(ctx, sess, from, "node", to, src); again == nil || again.ID != first.ID {
		t.Fatalf("the repeat returned %v", again)
	}
	if Sourced(ctx, sess, first, time.Time{}, src) {
		t.Fatal("the repeat within the window was written")
	}

	now = now.Add(writtenFor + time.Second)
	Link(ctx, sess, from, "node", to, src)
	if !Sourced(ctx, sess, first, time.Time{}, src) {
		t.Error("the write after the window was skipped")
	}
}

// A relation to an entity the session deleted is written again, and fails,
// instead of being answered with the edge the cache still holds.
func TestDeletedEntitiesAreNotAnsweredFromTheCache(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "SourceA", Confidence: 90}
	ctx := context.Background()

	from := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	to := sess.Asset(t, &oamdns.FQDN{Name: "old.example.com"})
	rel := &oamgen.SimpleRelation{Name: "node"}
	first, err := Relate(ctx, sess, from, rel, to, src)
	if err != nil || first == nil {
		t.Fatalf("the relation was not created: %v", err)
	}
	if again, err := Relate(ctx, sess, from, rel, to, src); err != nil || again == nil || again.ID != first.ID {
		t.Fatalf("the repeat returned %v, %v", again, err)
	}

	if err := DeleteEntity(ctx, sess, to.ID); err != nil {
		t.Fatal(err)
	}
	if edge, err := Relate(ctx, sess, from, rel, to, src); err == nil {
		t.Errorf("a relation to a deleted entity returned %v", edge)
	}

	written.Lock()
	_, kept := written.involving[writtenKey{session: sess.ID(), key: to.ID}]
	written.Unlock()
	if kept {
		t.Error("the deleted entity's writes are still indexed")
	}
}
