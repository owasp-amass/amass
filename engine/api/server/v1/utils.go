// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type ErrorResponse struct {
	Error   string `json:"error"`
	Details string `json:"details,omitempty"`
	Code    int    `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string, err error) {
	out := ErrorResponse{Error: msg, Code: status}
	if err != nil {
		out.Details = err.Error()
	}
	writeJSON(w, status, out)
}

func readRawJSON(r *http.Request) (json.RawMessage, error) {
	var raw json.RawMessage
	defer func() { _ = r.Body.Close() }()

	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}

	if len(raw) == 0 {
		return nil, ErrBadRequest
	}
	return raw, nil
}

func looksLikeJSONObject(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) >= 2 && raw[0] == '{' && raw[len(raw)-1] == '}'
}

func (v *V1Handlers) PutAsset(ctx context.Context, sess et.Session, asset oam.Asset) (string, error) {
	var entity *dbt.Entity
	if asset.AssetType() == oam.TLSCertificate {
		// A TLS certificate is identified by its issuer and serial together
		// (RFC 5280 makes a serial unique per issuer only), which a single
		// column content filter cannot express; finding by serial alone could
		// match a different issuer's certificate. CreateAsset upserts by the
		// full identity, so store it directly.
		var err error
		if entity, err = sess.DB().CreateAsset(ctx, asset); err != nil {
			return "", err
		} else if entity == nil {
			return "", errors.New("the asset was not stored")
		}
	} else if filter, err := defaultContentFilter(asset); err != nil {
		return "", err
	} else if ents, err := sess.DB().FindEntitiesByContent(ctx, asset.AssetType(), time.Time{}, 1,
		filter); err == nil && len(ents) > 0 && ents[0] != nil {
		entity = ents[0]
	} else if entity, err = sess.DB().CreateAsset(ctx, asset); err != nil {
		return "", err
	} else if entity == nil {
		return "", errors.New("the asset was not stored")
	}

	// Create and schedule new event
	event := &et.Event{
		Name:       asset.Key(),
		Entity:     entity,
		Dispatcher: v.dis,
		Session:    sess,
	}

	if err := v.dis.DispatchEvent(event); err != nil {
		return "", err
	}
	return entity.ID, nil
}

// putWorkers is how many assets of a bulk request are stored at once, so a
// large request does not take every database connection.
const putWorkers = 8

func (v *V1Handlers) PutAssets(ctx context.Context, sess et.Session, assets []oam.Asset) (int64, error) {
	work := make(chan oam.Asset)
	var failed atomic.Int64
	var wg sync.WaitGroup

	for range min(putWorkers, len(assets)) {
		wg.Add(1)
		go func() {
			defer et.Guard(sess, "storing the assets of a request")
			defer wg.Done()

			for a := range work {
				v.putOne(ctx, sess, a, &failed)
			}
		}()
	}
	for _, a := range assets {
		work <- a
	}
	close(work)
	wg.Wait()

	if n := failed.Load(); n != 0 {
		v.log.Warn("some assets failed to ingest", "failed", n, "total", len(assets))
	}
	return int64(len(assets)) - failed.Load(), nil
}

// putOne stores one asset of a bulk request. An asset that is not stored,
// or whose storing panics, is counted as failed, and the worker goes on to
// the next: a worker that stopped would leave the request waiting on the
// assets not yet handed out.
func (v *V1Handlers) putOne(ctx context.Context, sess et.Session, a oam.Asset, failed *atomic.Int64) {
	defer et.Guard(sess, "storing an asset of a request", func() { failed.Add(1) })

	if _, err := v.PutAsset(ctx, sess, a); err != nil {
		failed.Add(1)
	}
}

func defaultContentFilter(asset oam.Asset) (dbt.ContentFilters, error) {
	switch asset.AssetType() {
	case oam.Account:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.AutnumRecord:
		return dbt.ContentFilters{"handle": asset.Key()}, nil
	case oam.AutonomousSystem:
		return dbt.ContentFilters{"number": asset.Key()}, nil
	case oam.ContactRecord:
		return dbt.ContentFilters{"discovered_at": asset.Key()}, nil
	case oam.DomainRecord:
		return dbt.ContentFilters{"domain": asset.Key()}, nil
	case oam.File:
		return dbt.ContentFilters{"url": asset.Key()}, nil
	case oam.FQDN:
		return dbt.ContentFilters{"name": asset.Key()}, nil
	case oam.FundsTransfer:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.GeoLocation:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.Identifier:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.IPAddress:
		return dbt.ContentFilters{"address": asset.Key()}, nil
	case oam.IPNetRecord:
		return dbt.ContentFilters{"handle": asset.Key()}, nil
	case oam.StreetAddress:
		return dbt.ContentFilters{"address": asset.Key()}, nil
	case oam.Netblock:
		return dbt.ContentFilters{"cidr": asset.Key()}, nil
	case oam.Organization:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.Person:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.Phone:
		return dbt.ContentFilters{"e164": asset.Key()}, nil
	case oam.Product:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.ProductRelease:
		return dbt.ContentFilters{"name": asset.Key()}, nil
	case oam.Service:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.CloudResource:
		return dbt.ContentFilters{"unique_id": asset.Key()}, nil
	case oam.URL:
		return dbt.ContentFilters{"url": asset.Key()}, nil
	}

	// A TLS certificate is identified by issuer and serial together, not by a
	// single column, so PutAsset stores it with CreateAsset and never asks for
	// its content filter.
	return nil, errors.New("invalid asset type")
}
