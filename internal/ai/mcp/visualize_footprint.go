// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/viz"
)

// footprint computes the drawing of a subject's controlled footprint.
func footprint(ctx context.Context, runner ai.ToolRunner, subject string) ([]viz.Node, []viz.Edge,
	lens.ControlledReport, error) {
	if runner.Graph == nil || runner.Catalog == nil {
		return nil, nil, lens.ControlledReport{}, errors.New("no database is configured")
	}

	root, err := resolveSubject(ctx, runner.Graph, subject)
	if err != nil {
		return nil, nil, lens.ControlledReport{}, err
	}

	report, err := lens.SearchControlled(ctx, runner.Graph, runner.Catalog, root, nil, vizSearchAssets, lens.LensLimits{})
	if err != nil {
		return nil, nil, report, err
	}
	report = lens.BalanceMatches(report, vizMaxAssets)

	nodes, edges := viz.FootprintGraph(report)
	return nodes, edges, report, nil
}
