// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// fakeSession provides what the plugin uses; other methods are unused.
type fakeSession struct {
	et.Session
	id      uuid.UUID
	ctx     context.Context
	cfg     *config.Config
	db      repository.Repository
	scope   *fakeScope
	backlog *fakeBacklog
	stats   *et.SessionStats
}

func (s *fakeSession) ID() uuid.UUID             { return s.id }
func (s *fakeSession) Ctx() context.Context      { return s.ctx }
func (s *fakeSession) Log() *slog.Logger         { return slog.New(slog.DiscardHandler) }
func (s *fakeSession) Config() *config.Config    { return s.cfg }
func (s *fakeSession) Scope() et.Scope           { return s.scope }
func (s *fakeSession) DB() repository.Repository { return s.db }
func (s *fakeSession) Backlog() et.Backlog       { return s.backlog }
func (s *fakeSession) Stats() *et.SessionStats   { return s.stats }
func (s *fakeSession) Done() bool                { return s.ctx.Err() != nil }
func (s *fakeSession) StartTime() time.Time      { return time.Time{} }
func (s *fakeSession) TmpDir() string            { return "" }

// fakeScope holds one in-scope organization and records additions, and
// the requests it was asked to admit. With rejects set it admits only on a
// person's approval, as a scope that found the evidence one party's word.
type fakeScope struct {
	et.Scope
	org     string
	rejects bool
	mu      sync.Mutex
	added   []string
	asked   []*et.AdmissionRequest
}

func (f *fakeScope) IsAssetInScope(a oam.Asset, _ int) (oam.Asset, int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if o, ok := a.(*oamorg.Organization); ok && o.Name == f.org {
		return a, 100
	}
	for _, k := range f.added {
		if k == a.Key() {
			return a, 100
		}
	}

	return nil, 0
}

func (f *fakeScope) Add(a oam.Asset) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.added = append(f.added, a.Key())
	return true
}

// Admit admits every request, as a scope with no policy would, unless it
// rejects: then only a request that carries a person's approval.
func (f *fakeScope) Admit(req *et.AdmissionRequest) (*et.AdmissionDecision, error) {
	f.mu.Lock()
	f.asked = append(f.asked, req)
	rejects := f.rejects
	f.mu.Unlock()

	for _, ev := range req.Evidence {
		if ev.Signal == et.SignalReviewApproved {
			rejects = false
		}
	}
	if rejects {
		return &et.AdmissionDecision{Request: req, Outcome: et.Rejected, DecidedBy: "evidence",
			Rationale: "one party's word; left for review"}, nil
	}
	f.Add(req.Entity.Asset)
	return &et.AdmissionDecision{Request: req, Outcome: et.Admitted, DecidedBy: "evidence"}, nil
}

// requests returns the requests the scope was asked to admit.
func (f *fakeScope) requests() []*et.AdmissionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]*et.AdmissionRequest(nil), f.asked...)
}

func (f *fakeScope) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.added...)
}

type fakeBacklog struct {
	et.Backlog
	mu       sync.Mutex
	enqueued []string
}

func (b *fakeBacklog) Enqueue(e *dbt.Entity) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.enqueued = append(b.enqueued, e.Asset.Key())
	return nil
}

// seed stores OWASP's registrant contact and another domain's registrant
// contact with the same phone and address.
func seed(t *testing.T, db repository.Repository) map[string]*dbt.Entity {
	t.Helper()

	ctx := context.Background()
	ents := map[string]*dbt.Entity{}
	create := func(name string, a oam.Asset) {
		e, err := db.CreateAsset(ctx, a)
		if err != nil {
			t.Fatal(err)
		}

		ents[name] = e
	}
	link := func(from, label, to string) {
		if _, err := db.CreateEdge(ctx, &dbt.Edge{Relation: &general.SimpleRelation{Name: label},
			FromEntity: ents[from], ToEntity: ents[to]}); err != nil {
			t.Fatal(err)
		}
	}

	create("owasp", &oamorg.Organization{ID: "owasp", Name: "OWASP Foundation"})
	create("cr-owasp", &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/owasp"})
	create("phone", &oamcon.Phone{Raw: "+1.3155557000", E164: "+1.3155557000"})
	create("loc", &oamcon.StreetAddress{Address: "100 Main Street, Utica NY", City: "Utica", Province: "NY", Country: "US"})
	create("dr", &oamreg.DomainRecord{Domain: "owasp.org"})
	create("owasp.org", &oamdns.FQDN{Name: "owasp.org"})
	create("cr-alt", &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/alumni"})
	create("dr-alt", &oamreg.DomainRecord{Domain: "owaspalumni.org"})
	create("owaspalumni.org", &oamdns.FQDN{Name: "owaspalumni.org"})

	link("cr-owasp", "organization", "owasp")
	link("cr-owasp", "phone", "phone")
	link("cr-owasp", "street_address", "loc")
	link("dr", "registrant_contact", "cr-owasp")
	link("owasp.org", "registration", "dr")
	link("cr-alt", "phone", "phone")
	link("cr-alt", "street_address", "loc")
	link("dr-alt", "registrant_contact", "cr-alt")
	link("owaspalumni.org", "registration", "dr-alt")
	// a certificate authority lists the other domain on OWASP's
	// certificate: a second party beside the registrant's own word
	create("www.owasp.org", &oamdns.FQDN{Name: "www.owasp.org"})
	create("cert", &oamcert.TLSCertificate{Version: "3", SerialNumber: "1234", SubjectCommonName: "www.owasp.org"})
	link("owasp.org", "node", "www.owasp.org")
	link("cert", "san_dns_name", "www.owasp.org")
	link("cert", "san_dns_name", "owaspalumni.org")
	return ents
}

func TestAttributionPassWritesAndWidensScopeOnSQLite(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "attribution.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()
	ents := seed(t, db)
	journal := filepath.Join(t.TempDir(), "review.jsonl")
	env := map[string]string{"AMASS_REVIEW_JOURNAL": journal}
	p := NewAttribution().(*plugin)
	p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	// Duplicate merging has its own test; this one counts only the pass.
	p.quiet, p.maxWait, p.mergeCheck = 50*time.Millisecond, time.Second, 0

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), db: db,
		scope: &fakeScope{org: "OWASP Foundation"}, backlog: &fakeBacklog{}, stats: &et.SessionStats{}}

	// A signal before any in-scope organization schedules nothing.
	if err := p.check(&et.Event{Entity: ents["owaspalumni.org"], Session: sess}); err != nil {
		t.Fatal(err)
	}
	if n := sess.stats.Background(); n != 0 {
		t.Fatalf("background work = %d before an in-scope organization arrived", n)
	}

	if err := p.check(&et.Event{Entity: ents["owasp"], Session: sess}); err != nil {
		t.Fatal(err)
	}
	if n := sess.stats.Background(); n != 1 {
		t.Fatalf("background work = %d, want the pending pass counted", n)
	}

	deadline := time.Now().Add(20 * time.Second)
	for sess.stats.Background() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := sess.stats.Background(); n != 0 {
		t.Fatalf("the pass did not finish: background work = %d", n)
	}

	edges, err := db.OutgoingEdges(context.Background(), ents["cr-alt"], time.Time{}, "organization")
	if err != nil || len(edges) != 1 || edges[0].ToEntity.ID != ents["owasp"].ID {
		t.Fatalf("organization edges from the shared-identity contact = %v, %v", edges, err)
	}

	tags, err := db.FindEdgeTags(context.Background(), edges[0], time.Time{})
	if err != nil || len(tags) != 1 || tags[0].Property.Name() != review.InferenceSource {
		t.Errorf("edge tags = %v, %v", tags, err)
	}

	added := map[string]bool{}
	for _, k := range sess.scope.keys() {
		added[k] = true
	}
	if !added["owaspalumni.org"] {
		t.Errorf("scope additions = %v, want owaspalumni.org", sess.scope.keys())
	}
	// The scope is given the ownership's own signals, each with who is
	// speaking, and its score: it decides, not the attribution.
	for _, req := range sess.scope.requests() {
		if req.Confidence <= 0 || len(req.Evidence) == 0 {
			t.Errorf("the request for %s carries confidence %d and %d pieces of evidence", req.Entity.Asset.Key(),
				req.Confidence, len(req.Evidence))
		}
		for _, ev := range req.Evidence {
			if ev.Signal == et.SignalOwnershipAttribution || ev.AssertedBy == "" {
				t.Errorf("the request for %s carries %q from %q, want a catalog signal and its speaker",
					req.Entity.Asset.Key(), ev.Signal, ev.AssertedBy)
			}
		}
	}

	entries, err := review.OpenJournal(journal, db).OwnershipEntries()
	if err != nil || len(entries) != 1 || entries[0].Status != review.ProposalApplied ||
		entries[0].Outcome.Reviewer != review.AutomaticReviewer {
		t.Errorf("journal = %+v, %v", entries, err)
	}
	// what the scope admitted is recorded as an applied scope expansion
	exp := scopeExpansion(t, review.OpenJournal(journal, db), ents["owasp"].ID, "owaspalumni.org")
	if exp.Status != review.ProposalApplied || exp.Reviewer != review.AutomaticReviewer || len(exp.SignalIDs) == 0 {
		t.Errorf("the scope expansion of the admitted domain = %+v", exp)
	}
}

// scopeExpansion returns the journal's latest record of the organization's
// scope expansion to the domain, or an empty one.
func scopeExpansion(t *testing.T, j *review.Journal, orgID, domain string) review.ScopeExpansion {
	t.Helper()

	all, err := j.ScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.ID == review.ScopeExpansionID(orgID, "FQDN", domain) {
			return e
		}
	}
	return review.ScopeExpansion{}
}

// A domain an ownership brought that the scope leaves out is recorded for
// review, with the ownership written all the same, and a person's approval
// of that record admits the domain at a later pass.
func TestAttributionRecordsWhatTheScopeLeavesOut(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "attribution.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()
	ents := seed(t, db)
	journal := filepath.Join(t.TempDir(), "review.jsonl")
	env := map[string]string{"AMASS_REVIEW_JOURNAL": journal}
	p := NewAttribution().(*plugin)
	p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	p.quiet, p.maxWait, p.mergeCheck = 50*time.Millisecond, time.Second, 0

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), db: db,
		scope:   &fakeScope{org: "OWASP Foundation", rejects: true},
		backlog: &fakeBacklog{}, stats: &et.SessionStats{}}
	pass := func() {
		t.Helper()
		if err := p.check(&et.Event{Entity: ents["owasp"], Session: sess}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for sess.stats.Background() != 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if n := sess.stats.Background(); n != 0 {
			t.Fatalf("the pass did not finish: background work = %d", n)
		}
	}
	inScope := func() bool {
		for _, k := range sess.scope.keys() {
			if k == "owaspalumni.org" {
				return true
			}
		}
		return false
	}

	pass()
	edges, err := db.OutgoingEdges(context.Background(), ents["cr-alt"], time.Time{}, "organization")
	if err != nil || len(edges) != 1 {
		t.Fatalf("the ownership was not written: %v, %v", edges, err)
	}
	j := review.OpenJournal(journal, db)
	exp := scopeExpansion(t, j, ents["owasp"].ID, "owaspalumni.org")
	if inScope() || exp.Status != review.ProposalPending || len(exp.SignalIDs) == 0 {
		t.Fatalf("in scope %v with the scope expansion %+v, want the domain left out and recorded for review",
			inScope(), exp)
	}
	// the record says which ownership brought the domain
	if exp.Ownership == "" {
		t.Errorf("the scope expansion %+v does not name the ownership that brought the domain", exp)
	}

	// the other assets it brought (the domain's registration) share one
	// record for the ownership
	var gains review.ScopeExpansion
	all, err := j.ScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.Kind() == review.ScopeGainsType && e.Ownership == exp.Ownership {
			gains = e
		}
	}
	registration := func(g review.ScopeGain) bool { return g.Type == string(oam.DomainRecord) }
	if gains.Status != review.ProposalPending || gains.Asset != exp.Ownership ||
		!slices.ContainsFunc(gains.Gains, registration) {
		t.Fatalf("the record for the ownership's other assets = %+v, want one pending with the registration", gains)
	}

	// a person approves that record: its assets are admitted at the next
	// pass, on the approval
	gains.Status, gains.Reviewer, gains.At = review.ProposalApplied, "analyst", time.Time{}
	if err := j.RecordScopeExpansion(gains); err != nil {
		t.Fatal(err)
	}
	pass()
	if !slices.ContainsFunc(sess.scope.requests(), func(r *et.AdmissionRequest) bool {
		_, isRecord := r.Entity.Asset.(*oamreg.DomainRecord)
		return isRecord && slices.ContainsFunc(r.Evidence, func(ev et.AdmissionEvidence) bool {
			return ev.Signal == et.SignalReviewApproved
		})
	}) {
		t.Error("the approved record did not admit the registration it lists")
	}

	// a person approves the domain's own record
	exp.Status, exp.Reviewer, exp.At = review.ProposalApplied, "analyst", time.Time{}
	if err := j.RecordScopeExpansion(exp); err != nil {
		t.Fatal(err)
	}
	pass()
	if !inScope() {
		t.Error("a person's approval did not admit the domain at the next pass")
	}
}

// A pending record for an ownership's other assets is retracted once all
// of them are in scope: nothing is left for a person to decide.
func TestGainsRecordSettlesWhenAllAreInScope(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "gains.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ents := seed(t, db)

	j := review.OpenJournal(filepath.Join(t.TempDir(), "review.jsonl"), db)
	scope := &fakeScope{org: "OWASP Foundation"}
	sess := &fakeSession{id: uuid.New(), ctx: context.Background(), cfg: config.NewConfig(), db: db, scope: scope,
		backlog: &fakeBacklog{}, stats: &et.SessionStats{}}
	tr := &tracker{p: NewAttribution().(*plugin), sess: sess, journal: j}

	rec := review.ScopeExpansion{OrgID: ents["owasp"].ID, Org: "OWASP Foundation", AssetType: review.ScopeGainsType,
		Asset: "own-1a2b", Ownership: "own-1a2b", SignalIDs: []string{"shared-registrant-details"},
		Gains:  []review.ScopeGain{{ID: ents["dr-alt"].ID, Type: string(oam.DomainRecord), Asset: "owaspalumni.org"}},
		Status: review.ProposalPending}
	if err := j.RecordScopeExpansion(rec); err != nil {
		t.Fatal(err)
	}
	org := graph.Asset{ID: ents["owasp"].ID, Type: "Organization", Key: "OWASP Foundation"}

	// out of scope: it waits
	tr.settleGains(context.Background(), org, tr.pendingGains())
	if len(tr.pendingGains()) != 1 {
		t.Fatal("a record whose asset is out of scope was settled")
	}

	// in scope another way: settled
	scope.Add(ents["dr-alt"].Asset)
	tr.settleGains(context.Background(), org, tr.pendingGains())
	if left := tr.pendingGains(); len(left) != 0 {
		t.Errorf("pending = %+v, want the record settled", left)
	}
	all, err := j.ScopeExpansions()
	if err != nil || len(all) != 1 || all[0].Status != review.ProposalRetracted ||
		all[0].Reviewer != review.RecheckReviewer || len(all[0].Gains) != 1 {
		t.Errorf("records = %+v, %v; want the record retracted by the re-check, its assets kept", all, err)
	}
}

func TestAttributionCanBeTurnedOff(t *testing.T) {
	p := NewAttribution().(*plugin)
	p.lookup = func(k string) (string, bool) {
		if k == "AMASS_ATTRIBUTION" {
			return "off", true
		}
		return "", false
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), scope: &fakeScope{org: "X"},
		stats: &et.SessionStats{}}
	if p.tracker(sess) != nil {
		t.Error("attribution ran with AMASS_ATTRIBUTION=off")
	}
}

func TestAttributionLoadsTheTrainedModel(t *testing.T) {
	dir := t.TempDir()
	model := `{"model_id":"ownership-test","task":"ownership_attribution","feature_version":"ownership-signals-v1",` +
		`"classes":[{"label":"unrelated","bias":0,"weights":{"identity":-1}},` +
		`{"label":"potential_relation","bias":0,"weights":{"identity":1}}],"skip_threshold":0.98,"review_threshold":0.8}`
	if err := os.WriteFile(filepath.Join(dir, ai.OwnershipKind.File), []byte(model), 0600); err != nil {
		t.Fatal(err)
	}

	p := NewAttribution().(*plugin)
	env := map[string]string{"AMASS_REVIEW_JOURNAL": filepath.Join(dir, "review.jsonl")}
	p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), scope: &fakeScope{org: "X"},
		stats: &et.SessionStats{}}
	if tr := p.tracker(sess); tr == nil || tr.model == nil || tr.model.ModelID != "ownership-test" {
		t.Fatalf("tracker = %+v", tr)
	}
}

func TestAttributionSkipsOrganizationsOutsideTheEnumeratedDomains(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "attribution.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()
	ents := seed(t, db)
	journal := filepath.Join(t.TempDir(), "review.jsonl")
	p := NewAttribution().(*plugin)
	p.lookup = func(k string) (string, bool) {
		if k == "AMASS_REVIEW_JOURNAL" {
			return journal, true
		}
		return "", false
	}
	p.quiet, p.maxWait, p.mergeCheck = 50*time.Millisecond, time.Second, 0

	// The enumeration asked about example.org, not owasp.org.
	cfg := config.NewConfig()
	cfg.Scope.Domains = []string{"example.org"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: cfg, db: db, scope: &fakeScope{org: "OWASP Foundation"},
		backlog: &fakeBacklog{}, stats: &et.SessionStats{}}

	if err := p.check(&et.Event{Entity: ents["owasp"], Session: sess}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(20 * time.Second)
	for sess.stats.Background() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if edges, err := db.OutgoingEdges(context.Background(), ents["cr-alt"], time.Time{}, "organization"); err == nil &&
		len(edges) != 0 {
		t.Errorf("attributed for an organization outside the enumerated domains: %v", edges)
	}
}

// An ended session's tracker is let go with what its passes kept, rather
// than kept until another session's event arrives, and an ended session
// gets no new one.
func TestEndedSessionsTrackerIsDropped(t *testing.T) {
	p := NewAttribution().(*plugin)
	env := map[string]string{"AMASS_REVIEW_JOURNAL": filepath.Join(t.TempDir(), "review.jsonl")}
	p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	ctx, cancel := context.WithCancel(context.Background())
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), scope: &fakeScope{org: "X"},
		stats: &et.SessionStats{}}
	tr := p.tracker(sess)
	if tr == nil {
		t.Fatal("no tracker for a running session")
	}
	tr.lasting = graph.NewLastingCache(nil)

	cancel()
	tr.finish()
	p.mu.Lock()
	_, kept := p.sessions[sess.id]
	p.mu.Unlock()
	if kept || tr.lasting != nil {
		t.Errorf("the ended session's tracker is kept (%v) or keeps its cache (%v)", kept, tr.lasting != nil)
	}
	if p.tracker(sess) != nil {
		t.Error("an ended session got a new tracker")
	}
}
