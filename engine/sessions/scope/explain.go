// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// Explain implements et.StandingExplainer: what the gate sees for the asset,
// what it stands as by itself, the scope entry it matches exactly or only
// nearly, the admission decision made about it, and whether it is held.
func (s *Scope) Explain(e *dbt.Entity) et.StandingReport {
	if e == nil || e.Asset == nil {
		return et.StandingReport{Standing: et.Unconsidered, Own: et.Unconsidered}
	}

	r := et.StandingReport{Standing: s.StandingOf(e), Own: s.Standing(e.Asset)}
	if m, conf := s.IsAssetInScope(e.Asset, 100); m != nil && conf > 0 {
		r.Match = entryLabel(m)
	} else if m, conf := s.IsAssetInScope(e.Asset, 0); m != nil && conf > 0 {
		r.NearMatch, r.NearAccuracy = entryLabel(m), conf
	}

	s.adm.Lock()
	if ae, ok := s.adm.byAsset[admissionKey(e.Asset)]; ok && ae.decision != nil {
		d := ae.decision
		sum := &et.AdmissionSummary{Outcome: d.Outcome, Confidence: d.Confidence, DecidedBy: d.DecidedBy,
			Rationale: d.Rationale, At: d.At}
		if d.Request != nil {
			sum.Via = d.Request.Via
		}
		r.Admission = sum
	}
	s.adm.Unlock()

	s.st.Lock()
	_, r.Held = s.st.held[e.ID]
	s.st.Unlock()
	return r
}

// entryLabel names a scope entry by its type and key.
func entryLabel(a oam.Asset) string { return string(a.AssetType()) + " " + a.Key() }
