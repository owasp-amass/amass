// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// listAttackPaths prints the attack paths of a domain (-d) or an
// organization (-org): the most likely paths and the fixes that break the
// most, or one path in full (-path). It reads only.
func listAttackPaths(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits, path int,
	format string, out io.Writer) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if path < 0 {
		return fmt.Errorf("-path %d: a path's number starts at 1", path)
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return err
	}
	r, err := attack.Plan(ctx, g, oamrepo.Catalog{}, root, limits)
	if err != nil {
		return err
	}

	switch format {
	case "text":
		_, err := fmt.Fprint(out, attack.FormatReport(r, path))
		return err
	case "json":
		if path > 0 {
			if path > len(r.Paths) {
				return fmt.Errorf("there are %d paths; -path is 1 to %d", len(r.Paths), len(r.Paths))
			}
			return writeJSON(out, struct {
				attack.Path
				Steps []attack.Step `json:"steps"`
			}{r.Paths[path-1], pathSteps(r, path-1)})
		}
		return writeJSON(out, r)
	}
	return fmt.Errorf("attack-paths format %q: use text or json", format)
}

// pathSteps are the steps of one path, in order.
func pathSteps(r attack.Report, i int) []attack.Step {
	var out []attack.Step
	for _, si := range r.Paths[i].Steps {
		out = append(out, r.Steps[si])
	}
	return out
}
