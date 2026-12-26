// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// slowWrites is a repository each of whose writes of an asset takes a while,
// as those waiting for a busy database's commits do. It counts the writes and
// the most made at once, and refuses the asset named refused.
type slowWrites struct {
	repository.Repository
	refused            string
	writes, now, atMax atomic.Int64
}

func (s *slowWrites) CreateAsset(ctx context.Context, asset oam.Asset) (*dbt.Entity, error) {
	n := s.now.Add(1)
	defer s.now.Add(-1)
	for most := s.atMax.Load(); n > most && !s.atMax.CompareAndSwap(most, n); most = s.atMax.Load() {
	}

	s.writes.Add(1)
	time.Sleep(20 * time.Millisecond)
	if asset.Key() == s.refused {
		return nil, errors.New("the database refused it")
	}
	return s.Repository.CreateAsset(ctx, asset)
}

func slowSession(t *testing.T, refused string) (*plugintest.Session, *slowWrites) {
	sess := plugintest.NewSession(t)
	slow := &slowWrites{refused: refused}
	sess.WrapDB(func(r repository.Repository) repository.Repository { slow.Repository = r; return slow })
	return sess, slow
}

func keys(ents []*dbt.Entity) []string {
	var out []string
	for _, e := range ents {
		out = append(out, e.Asset.Key())
	}
	return out
}

// A source's names are stored several at a time, each once however often the
// source lists it, and come back in its order without one that failed.
func TestStoreFQDNsTogether(t *testing.T) {
	sess, slow := slowSession(t, "host7.example.com")
	src := &et.Source{Name: "Test", Confidence: 80}

	var names, want []string
	for i := range 40 {
		name := fmt.Sprintf("host%d.example.com", i)
		names = append(names, name, "host0.example.com")
		if i != 7 {
			want = append(want, name)
		}
	}
	if got := keys(StoreFQDNsWithSource(sess, names, src, "Test", "Test-Handler")); !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}
	if n := slow.writes.Load(); n != 40 {
		t.Errorf("%d writes for 40 names", n)
	}
	if n := slow.atMax.Load(); n < 2 || n > storeWidth {
		t.Errorf("%d names were stored at once, want 2 to %d", n, storeWidth)
	}

	if got := StoreFQDNsWithSource(sess, nil, src, "Test", "Test-Handler"); len(got) != 0 {
		t.Errorf("no names gave %v", got)
	}
}

// What a source says of a blacklisted name is not stored.
func TestBlacklistedNamesAreNotStored(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddBlacklist("payroll.example.com")
	src := &et.Source{Name: "Test", Confidence: 80}

	got := keys(StoreFQDNsWithSource(sess, []string{"payroll.example.com", "www.example.com", "vpn.Payroll.example.com"}, src,
		"Test", "Test-Handler"))
	got = append(got, keys(StoreEmailsWithSource(sess, []string{"ops@payroll.example.com", "ops@example.com"}, src,
		"Test", "Test-Handler"))...)
	if want := []string{"www.example.com", "email:ops@example.com"}; !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}
}

func TestStoreEmailsTogether(t *testing.T) {
	sess, _ := slowSession(t, "")
	got := StoreEmailsWithSource(sess, []string{"Ops@example.com", "admin@example.com", "ops@EXAMPLE.com"},
		&et.Source{Name: "Test", Confidence: 80}, "Test", "Test-Handler")
	if want := []string{"email:ops@example.com", "email:admin@example.com"}; !slices.Equal(keys(got), want) {
		t.Errorf("stored %v, want %v", keys(got), want)
	}
}

// The time allowed grows with the list: a fixed limit cut long lists short.
func TestStoreTimeoutGrowsWithTheList(t *testing.T) {
	if few, many := storeTimeout(10), storeTimeout(50000); few < 30*time.Second || many < 30*time.Minute {
		t.Errorf("10 assets are allowed %s and 50,000 %s", few, many)
	}
}
