// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usaspending

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// recipientProfile is the part of a USAspending recipient profile
// (/api/v2/recipient/<recipient_id>/) that names the recipient's parent in
// the SAM.gov entity hierarchy.
type recipientProfile struct {
	UEI        string `json:"uei"`
	ParentUEI  string `json:"parent_uei"`
	ParentName string `json:"parent_name"`
}

// storeParent reads the parent USAspending's recipient profile names for the
// organization's recipient ID and stores it as the registry states it, as
// the GLEIF collector stores a direct parent: the parent Organization, with
// its UEI, --subsidiary--> the organization. A parent already recorded with
// that UEI is reused, and one that is the organization itself is skipped.
func (h *awards) storeParent(e *et.Event, orgent *dbt.Entity, uei, recipientID string) {
	p, ok := h.profile(e, recipientID)
	parentUEI := strings.ToUpper(strings.TrimSpace(p.ParentUEI))
	name := strings.TrimSpace(p.ParentName)
	if !ok || !strings.EqualFold(strings.TrimSpace(p.UEI), uei) || parentUEI == "" || parentUEI == uei || name == "" {
		return
	}

	parent, err := org.FindOrgByUEI(e.Session, parentUEI, h.plugin.source)
	if err != nil || parent == nil {
		if parent, err = org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: name},
			h.plugin.source); err != nil || parent == nil {
			return
		}
		_, _ = org.CreateOrgIdentifier(e.Session, parent, org.UEIIdentifier, parentUEI, h.plugin.source)
	}
	if parent.ID == orgent.ID {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	if _, err := support.Relate(ctx, e.Session, parent, &oamgen.SimpleRelation{Name: "subsidiary"}, orgent,
		h.plugin.source); err != nil {
		return
	}
	e.Session.Log().Info("recipient parent stored", "parent", name, "parent_uei", parentUEI, "uei", uei,
		slog.Group("plugin", "name", h.plugin.name, "handler", h.name))
	org.DispatchOrg(e, parent)
}

// profile reads a recipient's USAspending profile.
func (h *awards) profile(e *et.Event, recipientID string) (recipientProfile, bool) {
	var p recipientProfile

	_ = support.WaitLimit(e.Session.Ctx(), h.plugin.rlimit)
	e.Session.NetSem().Acquire()
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: h.plugin.api + "/recipient/" + url.PathEscape(recipientID) + "/",
	})
	e.Session.NetSem().Release()
	if err != nil || resp.StatusCode != 200 || json.Unmarshal([]byte(resp.Body), &p) != nil {
		return p, false
	}
	return p, true
}
