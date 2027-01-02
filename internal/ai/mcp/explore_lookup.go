// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
)

// The explorer's "Look up who holds it" button: for an asset with no owner, the
// engine asks the registries for the registration that would name one, in a
// session of its own that does only that (collect.Manager.LookupOwner), and
// the explorer shows the asset again with what was found. Only a link the
// operator's connection drew may ask, as only it may decide proposals: a
// lookup goes out on the network and writes to the database.

const (
	maxLookupBytes = 4 << 10
	// lookupWait bounds one lookup request, the engine's work and reading
	// the asset again.
	lookupWait = 3 * time.Minute
)

// lookupAccess says whether a link may ask the engine for an owner lookup,
// and why not.
func (v *VizLinks) lookupAccess(l vizLink) (bool, string) {
	switch {
	case !l.review:
		return false, "This explorer was opened through a read-only connection, which cannot ask the engine " +
			"for lookups. Ask for it through the operator's connection."
	case v.Operator == nil || v.Operator.Collect == nil:
		return false, "The server is not in operator mode, so it cannot ask the engine for lookups."
	}
	return true, ""
}

// lookupAnswer is what an owner lookup gives the explorer: how the lookup
// ended, and the asset as it stands after it.
type lookupAnswer struct {
	Lookup collect.OwnerLookupResult `json:"lookup"`
	Asset  explore.AssetDetail       `json:"asset"`
	Text   string                    `json:"text"`
}

// serveLookup looks up the owner of the asset posted as JSON, {"id": ...}:
// the registration its details name as missing (Hosting.Lookup).
func (v *VizLinks) serveLookup(w http.ResponseWriter, r *http.Request, l vizLink) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	if r.Method != http.MethodPost {
		writeExploreError(w, http.StatusMethodNotAllowed, errors.New("a lookup is posted"))
		return
	}
	// a form another page posts cannot carry JSON without the browser
	// asking this server first, which it never allows
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		writeExploreError(w, http.StatusUnsupportedMediaType, errors.New("a lookup is posted as JSON"))
		return
	}
	if ok, why := v.lookupAccess(l); !ok {
		writeExploreError(w, http.StatusForbidden, errors.New(why))
		return
	}
	if v.Runner.Graph == nil {
		writeExploreError(w, http.StatusServiceUnavailable, errors.New("no database is configured"))
		return
	}

	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLookupBytes)).Decode(&req); err != nil ||
		req.ID == "" {
		writeExploreError(w, http.StatusBadRequest, errors.New("the asset to look up could not be read"))
		return
	}

	// the lookup outlives a closed page, as a decision does
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), lookupWait)
	defer cancel()
	e := v.explorer()
	before, err := e.Detail(ctx, req.ID)
	if err != nil {
		writeExploreError(w, http.StatusNotFound, err)
		return
	}
	lk := before.Hosting.Lookup
	if lk == nil {
		writeExploreError(w, http.StatusBadRequest, errors.New("no registration lookup would name who "+
			"this asset belongs to"))
		return
	}

	res, err := v.Operator.Collect.LookupOwner(ctx, lk.Kind, lk.Value)
	if err != nil {
		writeExploreError(w, http.StatusBadGateway, err)
		return
	}
	after, err := e.Detail(ctx, req.ID)
	if err != nil {
		writeExploreError(w, http.StatusInternalServerError, err)
		return
	}
	_ = json.NewEncoder(w).Encode(lookupAnswer{Lookup: res, Asset: after, Text: lookupText(res, after)})
}

// lookupText says in a line what the lookup found.
func lookupText(res collect.OwnerLookupResult, after explore.AssetDetail) string {
	what := fmt.Sprintf("The registration of %s", res.Value)
	switch {
	case ownerNames(after) != "":
		return fmt.Sprintf("%s was looked up: it belongs to %s.", what, ownerNames(after))
	case !res.Finished:
		return what + " was asked for, and the registry had not answered all of it in time; what it did " +
			"answer is kept. Try again later."
	case after.Hosting.Missing != "":
		return what + " was looked up, and still does not say who it belongs to. " + after.Hosting.Missing
	}
	return what + " was looked up, and does not say who it belongs to."
}

// ownerNames names who an asset belongs to; a privacy service its
// registration names stands in for them, and is left out.
func ownerNames(d explore.AssetDetail) string {
	var out []string
	for _, o := range d.Ownership.Owners {
		if !o.StandIn {
			out = append(out, graph.AssetLabel(o.Org))
		}
	}
	return strings.Join(out, ", ")
}
