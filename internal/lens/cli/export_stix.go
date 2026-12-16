// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/asset-db/repository"
)

// bundlePusher adds a bundle's objects to a collection of another system
// and says what became of them (taxii.Client).
type bundlePusher interface {
	Add(ctx context.Context, objects []json.RawMessage) (taxii.Result, error)
}

// stixPusher makes the client of the TAXII server -to taxii names, from
// where the configuration says it is (options.export.taxii) and its
// credentials: a token, or a user name and a password, in the export
// credential set of the database's encrypted store or else in the
// environment. None is read from a flag.
func stixPusher(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (*taxii.Client, error) {
	settings := cfg.ExportSettings(taxii.Name)
	if err := checkSettings(taxii.Name, settings, taxii.Settings()); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	var cred taxii.Credentials
	if cred.Token, err = secret(taxii.CredentialSource, "apikey"); err != nil {
		return nil, err
	}
	if cred.Username, err = secret(taxii.CredentialSource, "username"); err != nil {
		return nil, err
	}
	if cred.Password, err = secret(taxii.CredentialSource, "password"); err != nil {
		return nil, err
	}
	return taxii.New(settings, cred)
}

// openctiPusher makes the client of the OpenCTI platform -to opencti
// names, from where the configuration says it is (options.export.opencti)
// and its API token, in the export credential set of the database's
// encrypted store or else in the environment. The token is not read from
// a flag.
func openctiPusher(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (*opencti.Client, error) {
	settings := cfg.ExportSettings(opencti.Name)
	if err := checkSettings(opencti.Name, settings, opencti.Settings()); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	token, err := secret(opencti.CredentialSource, "apikey")
	if err != nil {
		return nil, err
	}
	return opencti.New(settings, token)
}

// exportSTIX delivers what root holds and what was found about it as one
// STIX 2.1 bundle: to the file named, to the TAXII server the request
// carries, or to out. It reads the database only, and says when a lens
// stopped early, since a bundle that is partial looks like one that is
// whole.
func exportSTIX(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	opt := stix.Options{At: time.Now(), TLP: req.tlp, Include: req.include}
	if err := opt.Check(); err != nil {
		return err
	}
	assets, findings := opt.Reads()
	in, err := subjectRecords(ctx, g, schema, root, req.limits, opt.At, assets, findings, d.errout)
	if err != nil {
		return err
	}
	bundle, err := stix.Build(in, opt)
	if err != nil {
		return err
	}
	return d.deliverBundle(ctx, bundle, in.Subject, req.push)
}

// subjectRecords reads what root holds (assets) and what was found about
// it (findings), as amass export inventory and amass export findings
// give them, for an export that carries both. It says when a lens
// stopped early, since an export that is partial looks like one that is
// whole.
func subjectRecords(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits, at time.Time, assets, findings bool, errout io.Writer) (stix.Input, error) {
	in := stix.Input{Subject: graph.AssetLabel(root), SubjectType: root.Type}
	if assets {
		r, err := lens.FindInventory(lens.WithOrigins(ctx), g, schema, root, limits)
		if err != nil {
			return in, err
		}
		if r.Truncated {
			_, _ = fmt.Fprintf(errout, "The assets are partial: the lens stopped early (%s)\n", r.Reason)
		}
		in.Assets, in.Origins = r.ExportAssets(at), r.Origins
	}
	if findings {
		r, err := attack.Plan(ctx, g, schema, root, limits)
		if err != nil {
			return in, err
		}
		rules, err := attack.Rules()
		if err != nil {
			return in, err
		}
		in.Findings, in.Techniques = r.ExportFindings(rules, at), rules.TechniqueNames()
		in.Tactics = rules.TechniqueTactics()
	}
	return in, nil
}

// deliverBundle writes the bundle to the file named, which only its owner
// can read, and adds its objects to the system push sends to; with
// neither, it writes the bundle to out. A bundle about nothing is written
// and not sent.
func (d delivery) deliverBundle(ctx context.Context, bundle stix.Bundle, subject string, push bundlePusher) error {
	counts := bundle.Counts()
	empty := counts["report"] == 0
	if empty {
		_, _ = fmt.Fprintf(d.errout, "Amass holds nothing for %s that a bundle carries\n", subject)
	}
	if d.path == "" && push == nil {
		return bundle.Write(d.out)
	}
	if d.path != "" {
		if err := writeOwnerFile(d.path, bundle.Write); err != nil {
			return err
		}
	}
	if push == nil || empty {
		return nil
	}
	objects, err := bundle.Encoded()
	if err != nil {
		return err
	}
	res, err := push.Add(ctx, objects)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(d.out, "Sent %d objects to %s in %d requests: %d stored, %d pending, %d refused\n", res.Sent,
		d.to, res.Requests, res.Stored, res.Pending, res.Refused)
	if res.Unreported > 0 {
		_, _ = fmt.Fprintf(d.out, "The server did not say what became of %d of them\n", res.Unreported)
	}
	for _, reason := range res.Reasons {
		_, _ = fmt.Fprintf(d.errout, "Refused: %s\n", reason)
	}
	return nil
}
