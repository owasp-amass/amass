// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/sarif"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

// reportPusher gives a subject's SARIF log to another system and says
// what that changed there (defectdojo.Client).
type reportPusher interface {
	Import(ctx context.Context, report []byte, subject string) (defectdojo.Result, error)
}

// sarifPusher makes the client of the DefectDojo -to defectdojo names,
// from where the configuration says it is and what it may change
// (options.export.defectdojo) and its API key: in the export credential
// set of the database's encrypted store, or else in the environment. The
// key is not read from a flag.
func sarifPusher(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (*defectdojo.Client, error) {
	settings := cfg.ExportSettings(defectdojo.Name)
	if err := checkSettings(defectdojo.Name, settings, defectdojo.Settings()); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	key, err := secret(defectdojo.CredentialSource, "apikey")
	if err != nil {
		return nil, err
	}
	return defectdojo.New(settings, key)
}

// exportSARIF delivers the findings of root as one SARIF 2.1.0 log: to
// the file named, to the DefectDojo the request carries, or to out. They
// are the findings amass export findings writes. It reads the database
// only.
func exportSARIF(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	r, err := attack.Plan(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	rules, err := attack.Rules()
	if err != nil {
		return err
	}
	at, subject := time.Now(), graph.AssetLabel(root)
	log := sarif.Build(r.ExportFindings(rules, at), sarif.Options{Subject: subject, SubjectType: root.Type, At: at,
		ToolVersion: afmt.Version})
	return d.deliverReport(ctx, log, subject, req.report)
}

// deliverReport writes the log to the file named, which only its owner
// can read, and gives it to the system push sends to; with neither, it
// writes the log to out. A log of no findings is written and not sent:
// it would tell a system that closes what a log lacks to close
// everything, and no findings may only mean that a lens could not read.
func (d delivery) deliverReport(ctx context.Context, log sarif.Log, subject string, push reportPusher) error {
	var report bytes.Buffer
	if err := log.Write(&report); err != nil {
		return err
	}
	if d.path == "" && push == nil {
		_, err := d.out.Write(report.Bytes())
		return err
	}
	if d.path != "" {
		if err := os.WriteFile(d.path, report.Bytes(), 0o600); err != nil {
			return err
		}
	}
	if push == nil {
		return nil
	}
	if log.Results() == 0 {
		_, _ = fmt.Fprintf(d.errout, "Nothing was sent to %s: Amass has no findings for %s, and a log of none could "+
			"close the findings held there\n", d.to, subject)
		return nil
	}
	res, err := push.Import(ctx, report.Bytes(), subject)
	if err != nil {
		return err
	}
	test := fmt.Sprintf("test %d", res.Test)
	if res.NewTest {
		test = "a new " + test
	}
	_, _ = fmt.Fprintf(d.out, "Sent %d findings to %s, into %s\n", log.Results(), d.to, test)
	if !res.Counted {
		_, _ = fmt.Fprintln(d.out, "It did not say what that changed")
		return nil
	}
	_, _ = fmt.Fprintf(d.out, "%d created, %d closed, %d opened again, %d unchanged; %d are open in the test now\n",
		res.Created, res.Closed, res.Reactivated, res.Untouched, res.Active)
	return nil
}
