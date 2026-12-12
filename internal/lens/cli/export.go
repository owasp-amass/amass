// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// exportFindings writes the findings of a domain (-d) or an organization
// (-org) as records, one for each asset: the findings the lenses give the
// attack-path planner, each with the attack step that uses it. It reads
// only. The records go to the file named, which only its owner can read
// (they say where an organization is weak), or to out.
func exportFindings(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits, format,
	path string, out io.Writer) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if format != export.FormatJSONL && format != export.FormatCSV {
		return fmt.Errorf("export format %q: use %s or %s", format, export.FormatJSONL, export.FormatCSV)
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return err
	}
	r, err := attack.Plan(ctx, g, oamrepo.Catalog{}, root, limits)
	if err != nil {
		return err
	}
	c, err := attack.Rules()
	if err != nil {
		return err
	}
	records := r.ExportFindings(c, time.Now())

	if path == "" {
		return export.WriteFindings(out, format, records)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := export.WriteFindings(file, format, records); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
