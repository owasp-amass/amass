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

type stubRepo struct {
	repository.Repository
	findEnts  []*dbt.Entity
	findErr   error
	createEnt *dbt.Entity
	createErr error
}

func (s *stubRepo) FindEntitiesByContent(_ context.Context, _ oam.AssetType, _ time.Time, _ int, _ dbt.ContentFilters) ([]*dbt.Entity, error) {
	return s.findEnts, s.findErr
}

func (s *stubRepo) CreateAsset(_ context.Context, _ oam.Asset) (*dbt.Entity, error) {
	return s.createEnt, s.createErr
}

type stubSession struct {
	et.Session
	db repository.Repository
}

func (s *stubSession) DB() repository.Repository {
	return s.db
}

func TestPutAssetReturnsErrorWithoutPanickingOnNilEntity(t *testing.T) {
	createErr := errors.New("bad parameter or other API misuse (21)")
	asset := oamdns.FQDN{Name: "example.com"}

	t.Run("CreateAsset error with nil entity", func(t *testing.T) {
		h := &V1Handlers{}
		sess := &stubSession{
			db: &stubRepo{
				findErr:   errors.New("not found"),
				createEnt: nil,
				createErr: createErr,
			},
		}

		id, err := h.PutAsset(context.Background(), sess, asset)
		if !errors.Is(err, createErr) {
			t.Fatalf("PutAsset() error = %v, want %v", err, createErr)
		}
		if id != "" {
			t.Fatalf("PutAsset() id = %q, want empty string", id)
		}
	})

	t.Run("FindEntitiesByContent empty slice falls back to CreateAsset", func(t *testing.T) {
		h := &V1Handlers{}
		sess := &stubSession{
			db: &stubRepo{
				findEnts:  nil,
				findErr:   nil,
				createEnt: nil,
				createErr: createErr,
			},
		}

		id, err := h.PutAsset(context.Background(), sess, asset)
		if !errors.Is(err, createErr) {
			t.Fatalf("PutAsset() error = %v, want %v", err, createErr)
		}
		if id != "" {
			t.Fatalf("PutAsset() id = %q, want empty string", id)
		}
	})

	t.Run("CreateAsset nil entity without error", func(t *testing.T) {
		h := &V1Handlers{}
		sess := &stubSession{
			db: &stubRepo{
				findErr:   errors.New("not found"),
				createEnt: nil,
				createErr: nil,
			},
		}

		id, err := h.PutAsset(context.Background(), sess, asset)
		if err == nil {
			t.Fatalf("PutAsset() expected error for nil entity, got nil")
		}
		if id != "" {
			t.Fatalf("PutAsset() id = %q, want empty string", id)
		}
	})
}
