// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/owasp-amass/amass/v6/internal/attack"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// attackTimeout bounds an attack plan, which reads thirteen lenses over the
// subject's footprint.
const attackTimeout = 4 * time.Minute

// attackView is the attack paths of a subject as the explorer draws them.
type attackView struct {
	attack.Report
	Subject explore.Node `json:"subject"`
}

// attackOverlay plans the attack paths of an asset: an organization, or a
// domain (its registered domain).
func (v *VizLinks) attackOverlay(ctx context.Context, id string) (attackView, error) {
	if v.Runner.Graph == nil || v.Runner.Catalog == nil {
		return attackView{}, errors.New("no database is configured")
	}
	root, err := resolveSubject(ctx, v.Runner.Graph, id)
	if err != nil {
		return attackView{}, err
	}
	if root.Type != "Organization" && root.Type != "FQDN" {
		if org, _, err := subjectOrganization(ctx, v.Runner.Graph, id); err == nil {
			root = org
		} else {
			return attackView{}, errors.New("attack paths start from an organization or a domain")
		}
	}
	g := v.reading(ctx)
	r, err := graph.Remembered(ctx, g, v.keptAs("attack paths", root.ID), func() (attack.Report, bool, error) {
		r, err := attack.Plan(ctx, g, v.Runner.Catalog, root, lens.LensLimits{})
		unread, partial := r.Unread()
		return r, len(unread)+len(partial) == 0, err
	})
	if err != nil {
		return attackView{}, err
	}
	return attackView{Report: r, Subject: explore.NodeOf(root)}, nil
}
