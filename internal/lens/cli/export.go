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

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	"github.com/owasp-amass/asset-db/repository"
)

// findingSender sends findings to another system and reports how many it
// took (export.Sender).
type findingSender interface {
	Send(ctx context.Context, findings []export.Finding) (int, error)
}

// exportSender makes the sender for the system -to names, from where the
// configuration says the system is (options.export.<system>) and its token
// or key: in the export credential set of the database's encrypted store,
// or else in the environment. Neither is read from a flag, so that no
// secret is left in a shell's history.
func exportSender(cfg *config.Config, repo repository.Repository, to string, lookup func(string) (string, bool),
	environ []string) (*export.Sender, error) {
	key, err := secrets.LoadKey(lookup)
	if err != nil {
		return nil, err
	}
	secret, _, err := secrets.Value(secrets.Open(repo, key), environ, export.CredentialSet,
		export.CredentialSource(to), export.CredentialField(to))
	if err != nil {
		return nil, err
	}
	return export.NewSender(to, cfg.ExportSettings(to), secret)
}

// exportFindings writes the findings of a domain (-d) or an organization
// (-org) as records, one for each asset: the findings the lenses give the
// attack-path planner, each with the attack step that uses it. It reads
// only. The records go to the file named, which only its owner can read
// (they say where an organization is weak), and to the system send sends
// to; with neither, to out. to names that system in what is printed.
func exportFindings(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits, format,
	path string, send findingSender, to string, out io.Writer) error {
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

	if path == "" && send == nil {
		return export.WriteFindings(out, format, records)
	}
	if path != "" {
		if err := writeFindingsFile(path, format, records); err != nil {
			return err
		}
	}
	if send == nil {
		return nil
	}
	sent, err := send.Send(ctx, records)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Sent %d findings to %s\n", sent, to)
	return err
}

// writeFindingsFile writes the records to a file only its owner can read.
func writeFindingsFile(path, format string, records []export.Finding) error {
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
