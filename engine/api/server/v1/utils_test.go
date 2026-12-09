// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"errors"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// failingRepo reports a failed lookup and a failed create, as the repository
// does for names it cannot store: an error together with a nil entity.
type failingRepo struct {
	repository.Repository
	createErr error
}

func (r *failingRepo) FindEntitiesByContent(context.Context, oam.AssetType, time.Time, int, dbt.ContentFilters) ([]*dbt.Entity, error) {
	return nil, errors.New("zero entities found")
}

func (r *failingRepo) CreateAsset(context.Context, oam.Asset) (*dbt.Entity, error) {
	return nil, r.createErr
}

type repoSession struct {
	et.Session
	db repository.Repository
}

func (s *repoSession) DB() repository.Repository { return s.db }

func TestPutAssetReturnsCreateError(t *testing.T) {
	want := errors.New("bad parameter or other API misuse (21)")
	v := &V1Handlers{}
	sess := &repoSession{db: &failingRepo{createErr: want}}

	id, err := v.PutAsset(context.Background(), sess, &oamdns.FQDN{Name: "example.com"})
	if !errors.Is(err, want) {
		t.Fatalf("expected the create error, got %v", err)
	}
	if id != "" {
		t.Fatalf("expected an empty entity ID, got %q", id)
	}
}

func TestPutAssetRejectsNilEntityWithoutError(t *testing.T) {
	v := &V1Handlers{}
	sess := &repoSession{db: &failingRepo{}}

	if _, err := v.PutAsset(context.Background(), sess, &oamdns.FQDN{Name: "example.com"}); err == nil {
		t.Fatal("expected an error when no entity was created")
	}
}
