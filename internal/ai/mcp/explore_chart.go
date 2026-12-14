// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/chart"
	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// chartView is a chart as the explorer draws it: the same numbers the
// chart tool and amass export chart draw as pictures, for the explorer's own
// interactive charts.
type chartView struct {
	chart.Chart
	Kind    string       `json:"kind"`
	Subject explore.Node `json:"subject"`
}

// chartKindView is a chart the explorer offers.
type chartKindView struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// chartKinds are the charts the explorer offers.
func chartKinds() []chartKindView {
	out := make([]chartKindView, len(chart.Kinds))
	for i, k := range chart.Kinds {
		out[i] = chartKindView{Name: k.Name, Description: k.Description}
	}
	return out
}

// chartOverlay draws a chart of an asset: an organization, or a domain, or
// the organization another asset belongs to.
func (v *VizLinks) chartOverlay(ctx context.Context, id, kind string) (chartView, error) {
	if v.Runner.Graph == nil || v.Runner.Catalog == nil {
		return chartView{}, errors.New("no database is configured")
	}
	k, err := chart.KindNamed(kind)
	if err != nil {
		return chartView{}, err
	}
	root, err := resolveSubject(ctx, v.Runner.Graph, id)
	if err != nil {
		return chartView{}, err
	}
	if root.Type != "Organization" && root.Type != "FQDN" {
		if org, _, err := subjectOrganization(ctx, v.Runner.Graph, id); err == nil {
			root = org
		} else {
			return chartView{}, errors.New("a chart is of an organization or a domain")
		}
	}
	c, err := k.Build(ctx, v.Runner.Graph, v.Runner.Catalog, root, lens.LensLimits{})
	if err != nil {
		return chartView{}, err
	}
	return chartView{Chart: c, Kind: k.Name, Subject: explore.NodeOf(root)}, nil
}
