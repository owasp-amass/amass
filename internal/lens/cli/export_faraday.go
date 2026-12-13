// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

// faradayWorkspace is a workspace of a Faraday (faraday.Client). Check
// only asks whether the account and the workspace are there; Send has
// Faraday import a report, which is the only change made.
type faradayWorkspace interface {
	Label() string
	Check(ctx context.Context) error
	Send(ctx context.Context, r faraday.Report, at time.Time, command string) (int, error)
}

// newFaradayWorkspace makes the workspace -to faraday names, from where
// the configuration says it is (options.export.faraday) and its account:
// in the export credential set of the database's encrypted store, or
// else in the environment. Neither the user nor the password is read
// from a flag.
func newFaradayWorkspace(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (faradayWorkspace, error) {
	settings := cfg.ExportSettings(faraday.Name)
	if err := checkSettings(faraday.Name, settings, faraday.Settings()); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	user, err := secret(faraday.CredentialSource, "username")
	if err != nil {
		return nil, err
	}
	password, err := secret(faraday.CredentialSource, "password")
	if err != nil {
		return nil, err
	}
	return faraday.New(settings, user, password)
}

// exportFaraday writes the findings of root as Faraday holds them, each
// a vulnerability of the host or the service it is about: as the CSV
// Faraday imports, or into the workspace the request carries. It reads
// the database only; what it does to a workspace is sendReport's.
func exportFaraday(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	made, report, err := aim.FaradayReport(ctx, g, schema, root, req.aimRequest(time.Time{}))
	if err != nil {
		return err
	}
	if req.workspace == nil {
		return d.deliverAimed(made, req)
	}
	summarizeAimed(d.errout, made, req)
	command := "export faraday -d " + req.domain
	if req.domain == "" {
		command = fmt.Sprintf("export faraday -org %q", req.org)
	}
	return sendReport(ctx, req.workspace, report, command, req.apply, d)
}

// sendReport has a Faraday workspace import the report, or with no
// apply checks that the account and the workspace are there and says
// what it would send. A report of no vulnerabilities is not sent.
// Faraday imports in the background, so what it made of the report is
// not known here.
func sendReport(ctx context.Context, to faradayWorkspace, report faraday.Report, command string, apply bool,
	d delivery) error {
	hosts, services, vulnerabilities := report.Counts()
	holds := fmt.Sprintf("%d vulnerabilities on %d hosts and %d services", vulnerabilities, hosts, services)
	if vulnerabilities == 0 {
		_, err := fmt.Fprintf(d.out, "Nothing to send to %s: no finding is about a host\n", to.Label())
		return err
	}
	if !apply {
		if err := to.Check(ctx); err != nil {
			return err
		}
		_, err := fmt.Fprintf(d.out, "Would send %s to %s\nFaraday would take them as an import: it creates what it "+
			"does not hold, and opens again a vulnerability it holds that was closed\nNothing was changed: add "+
			"-apply to send them\n", holds, to.Label())
		return err
	}
	id, err := to.Send(ctx, report, time.Now(), command)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(d.out, "Sent %s to %s, as its command %d\nFaraday imports them in the background: it creates "+
		"what it does not hold, and opens again a vulnerability it holds that was closed\n", holds, to.Label(), id)
	return err
}
