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
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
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

// An asset the session stored with a source is not written again within
// writtenFor when its content is the same: the entity that write returned
// is the answer. Other content, and the same content after the window, are
// written. An organization is always written.
func TestRepeatAssetsAreAnsweredFromTheCache(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "SourceA", Confidence: 90}
	now := time.Now()
	writtenNow = func() time.Time { return now }
	defer func() { writtenNow = time.Now }()

	ctx := context.Background()
	// stored reports whether the entity's row is in the database; gone
	// deletes it behind the session's back, so that a store that reaches
	// the database shows
	stored := func(ent *dbt.Entity) bool {
		got, err := sess.DB().FindEntityById(ctx, ent.ID)
		return err == nil && got != nil
	}
	gone := func(ent *dbt.Entity) {
		t.Helper()
		if err := sess.DB().DeleteEntity(ctx, ent.ID); err != nil {
			t.Fatal(err)
		}
	}

	page := &oamurl.URL{Raw: "https://www.example.com/a", Scheme: "https", Host: "www.example.com", Path: "/a"}
	first, err := CreateAsset(ctx, sess, page, src)
	if err != nil || first == nil || !stored(first) {
		t.Fatalf("the asset was not stored: %v", err)
	}
	gone(first)
	if again, err := CreateAsset(ctx, sess, page, src); err != nil || again != first || stored(first) {
		t.Fatalf("the same asset within the window was written again: %v, %v", again, err)
	}
	// another source has not stored it: written
	other, err := CreateAsset(ctx, sess, page, &et.Source{Name: "SourceB", Confidence: 80})
	if err != nil || other == nil || !stored(other) {
		t.Fatalf("the asset from another source was not written: %v", err)
	}

	// other content is written, and is what the cache then answers with
	changed := *page
	changed.Fragment = "top"
	second, err := CreateAsset(ctx, sess, &changed, src)
	if err != nil || second == nil || !stored(second) {
		t.Fatalf("the asset with other content was not written: %v", err)
	}
	gone(second)
	if again, err := CreateAsset(ctx, sess, &changed, src); err != nil || again != second || stored(second) {
		t.Fatalf("the changed asset within the window was written again: %v, %v", again, err)
	}

	now = now.Add(writtenFor + time.Second)
	if late, err := CreateAsset(ctx, sess, &changed, src); err != nil || late == nil || !stored(late) {
		t.Errorf("the asset after the window was not written: %v", err)
	}

	company := &oamorg.Organization{ID: "acme-1", Name: "Acme Corporation"}
	org, err := CreateAsset(ctx, sess, company, src)
	if err != nil || org == nil {
		t.Fatalf("the organization was not stored: %v", err)
	}
	gone(org)
	if again, err := CreateAsset(ctx, sess, company, src); err != nil || again == nil || !stored(again) {
		t.Errorf("an organization was answered from the cache: %v, %v", again, err)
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
