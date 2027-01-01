// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// singleReads counts the reads that answer for one asset.
type singleReads struct {
	*sqlite3.SqliteRepository
	n map[string]int
}

func (s *singleReads) FindEntityById(ctx context.Context, id string) (*dbt.Entity, error) {
	s.n["entity"]++
	return s.SqliteRepository.FindEntityById(ctx, id)
}

func (s *singleReads) FindEntitiesByContent(ctx context.Context, atype oam.AssetType, since time.Time, limit int,
	filters dbt.ContentFilters) ([]*dbt.Entity, error) {
	s.n["content"]++
	return s.SqliteRepository.FindEntitiesByContent(ctx, atype, since, limit, filters)
}

func (s *singleReads) OutgoingEdges(ctx context.Context, e *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge,
	error) {
	s.n["edges"]++
	return s.SqliteRepository.OutgoingEdges(ctx, e, since, labels...)
}

// The related-domains search goes through every host of the organization,
// and does not ask the database about each by itself: an organization with
// thousands of hosts is searched in the minute the engine gives it.
func TestRelatedDomainsReadsHostsTogether(t *testing.T) {
	repo := openSQLite(t, "related.db")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := mergeFixture{t: t, ctx: ctx, repo: repo}
	org := f.asset(&oamorg.Organization{ID: "acme:1", Name: "Acme University"})
	apex := f.asset(&oamdns.FQDN{Name: "acme.org"})
	dr := f.asset(&oamreg.DomainRecord{Domain: "acme.org", Name: "acme.org", ID: "acme.org"})
	f.edge(apex, dr, "registration", "RDAP")
	cr := f.asset(&contact.ContactRecord{DiscoveredAt: "https://rdap.example/acme.org"})
	f.edge(dr, cr, "registrant_contact", "RDAP")
	f.edge(cr, org, "organization", "RDAP")
	const hosts = 400
	for i := range hosts {
		f.edge(apex, f.asset(&oamdns.FQDN{Name: fmt.Sprintf("h%d.acme.org", i)}), "node", "DNS")
	}

	sql, ok := repo.(*sqlite3.SqliteRepository)
	if !ok {
		t.Fatalf("the repository is a %T", repo)
	}
	counted := &singleReads{SqliteRepository: sql, n: map[string]int{}}
	if _, err := lens.FindRelatedDomainsAnchored(ctx, Adapter{Repo: counted}, Catalog{}, org.ID,
		[]string{"acme.org"}); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range counted.n {
		total += n
	}
	if total > hosts/2 {
		t.Errorf("%d reads of one asset each for %d hosts: %v", total, hosts, counted.n)
	}
}
