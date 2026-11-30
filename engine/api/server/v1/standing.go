// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// GetStandingHandler godoc
//
// @Summary      Explain where an asset stands with a session's scope
// @Description  Returns, for a stored asset, what the expansion policy's gate sees, what the asset stands as by
// @Description  itself, the scope entry it matches exactly or only nearly, the admission decision made about it,
// @Description  and whether the gate holds it.
// @Tags         scope
// @Produce      json
// @Param        session_token  path  string  true  "Session token (UUID)"
// @Param        entity_id      path  string  true  "Asset database ID"
// @Success      200  {object}  et.StandingReport
// @Failure      400  {object}  ErrorResponse  "Invalid session token"
// @Failure      404  {object}  ErrorResponse  "Session or asset not found"
// @Failure      501  {object}  ErrorResponse  "The session's scope cannot explain standings"
// @Router       /sessions/{session_token}/standing/{entity_id} [get]
func (v *V1Handlers) GetStandingHandler(w http.ResponseWriter, r *http.Request) {
	sess, ok := v.session(w, r)
	if !ok {
		return
	}
	ex, ok := sess.Scope().(et.StandingExplainer)
	if !ok {
		writeError(w, http.StatusNotImplemented, "the session's scope cannot explain standings",
			errors.New("not implemented"))
		return
	}

	id := strings.TrimSpace(mux.Vars(r)["entity_id"])
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ent, err := sess.DB().FindEntityById(ctx, id)
	if err != nil || ent == nil || ent.Asset == nil {
		writeError(w, http.StatusNotFound, "asset not found", ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, ex.Explain(ent))
}
