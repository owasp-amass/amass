// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// serveLinks answers with the stored relations that join the drawn assets:
// {"ids", "new"}, those of the new ones alone when they are named. It only
// reads, for any link, and is posted because the IDs of a large drawing are
// longer than an address may be.
func (v *VizLinks) serveLinks(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	var req struct{ IDs, New []string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWebToolArgs)).Decode(&req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the request could not be read: %w", err))
		return
	}
	if v.Runner.Graph == nil {
		writeExploreError(w, http.StatusServiceUnavailable, errors.New("no database is configured"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), exploreTimeout)
	defer cancel()
	edges, err := v.explorer().Links(ctx, req.IDs, req.New)
	if err != nil {
		writeExploreError(w, http.StatusBadRequest, err)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"edges": edges})
}
