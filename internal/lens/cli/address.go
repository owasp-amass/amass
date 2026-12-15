// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// listAtAddress shows what is at a street address (lens.AtAddress): its
// position, the organizations listed at it, who listed each, and their
// identifiers and websites. The explorer's address view shows the same.
func listAtAddress(ctx context.Context, g graph.Graph, address, format string, out io.Writer) error {
	e := explore.Explorer{Graph: g, Schema: oamrepo.Catalog{}}
	addr, candidates, err := e.FindAddress(ctx, address, oamrepo.Catalog{}.SearchFields())
	if err != nil {
		return err
	}
	if len(candidates) > 0 {
		var ids []string
		for _, c := range candidates {
			ids = append(ids, c.ID+" ("+c.Label+")")
		}
		return fmt.Errorf("several stored addresses match; give one by its ID with -address: %s",
			strings.Join(ids, "; "))
	}

	v, err := lens.AtAddress(ctx, g, oamrepo.Catalog{}, addr, lens.LensLimits{})
	if err != nil {
		return err
	}
	if format == "json" {
		return writeJSON(out, v)
	}
	_, err = fmt.Fprint(out, v.Text())
	return err
}
