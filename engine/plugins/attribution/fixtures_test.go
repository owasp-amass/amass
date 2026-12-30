// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/asset-db/repository"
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
