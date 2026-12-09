// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// StoreLicensee records a broadcast regulator's statement that licensee
// holds the license of the station: the licensee Organization
// --org_unit--> the station, as the regulator states it, with src as the
// source. A licensee that is the station itself stores no edge. The
// licensee is dispatched, and the station's evidence is marked stored. It
// returns the licensee, or nil.
func StoreLicensee(e *et.Event, station *dbt.Entity, licensee string, src *et.Source, logged ...any) *dbt.Entity {
	lic, err := CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: licensee}, src)
	if err != nil || lic == nil || lic.ID == station.ID {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	if _, err := support.Relate(ctx, e.Session, lic, &oamgen.SimpleRelation{Name: "org_unit"}, station,
		src); err != nil {
		return nil
	}
	e.Session.Log().Info("broadcast licensee stored", append([]any{"licensee", licensee,
		slog.Group("plugin", "name", src.Name)}, logged...)...)
	support.OrgEvidenceStored(e.Session, station)
	DispatchOrg(e, lic)
	return lic
}
