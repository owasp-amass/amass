// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// exportNavigator writes the findings of root as a layer of the ATT&CK
// Navigator: the techniques that what was found opens up, each scored by
// its most severe finding. It reads only.
func exportNavigator(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	made, err := aim.Navigator(ctx, g, schema, root, req.aimRequest(time.Time{}))
	if err != nil {
		return err
	}
	return d.deliverAimed(made, req)
}
