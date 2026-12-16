// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

// mispInstance is the MISP an event is put into (misp.Client).
type mispInstance interface {
	Put(ctx context.Context, e misp.Event) (misp.Result, error)
}

// mispSettings reads who the event reaches from options.export.misp,
// which a file written for MISP carries too.
func mispSettings(cfg *config.Config) (map[string]string, misp.Options, error) {
	settings := cfg.ExportSettings(misp.Name)
	if err := checkSettings(misp.Name, settings, misp.Settings()); err != nil {
		return nil, misp.Options{}, err
	}
	opt, err := misp.ReadOptions(settings)
	return settings, opt, err
}

// newMISPInstance makes the MISP -to misp names, from where the
// configuration says it is (options.export.misp) and its API key, in the
// export credential set of the database's encrypted store or else in the
// environment. The key is not read from a flag.
func newMISPInstance(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (mispInstance, error) {
	settings, _, err := mispSettings(cfg)
	if err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	key, err := secret(misp.CredentialSource, "apikey")
	if err != nil {
		return nil, err
	}
	return misp.New(settings, key)
}

// exportMISP writes what root holds and what was found about it as one
// MISP event: to the file named, which only its owner can read, to out,
// or into the MISP the request carries, where it is created once and
// updated every run after. It reads the database only, and nothing is
// ever marked for detection.
func exportMISP(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	opt := req.mispOpt
	opt.At, opt.TLP = time.Now(), req.tlp
	if err := opt.Check(); err != nil {
		return err
	}
	parts := stix.Options{Include: req.include}
	if err := parts.Check(); err != nil {
		return err
	}
	assets, findings := parts.Reads()
	in, err := subjectRecords(ctx, g, schema, root, req.limits, opt.At, assets, findings, d.errout)
	if err != nil {
		return err
	}
	event, err := misp.Build(misp.Input{Subject: in.Subject, Assets: in.Assets, Findings: in.Findings}, opt)
	if err != nil {
		return err
	}
	if len(event.Event.Attribute) == 0 {
		_, _ = fmt.Fprintf(d.errout, "Amass holds nothing for %s that a MISP event carries\n", in.Subject)
	}
	if d.path != "" {
		if err := writeOwnerFile(d.path, event.Write); err != nil {
			return err
		}
	}
	if req.misp == nil {
		if d.path == "" {
			return event.Write(d.out)
		}
		return nil
	}
	if len(event.Event.Attribute) == 0 {
		return nil
	}
	res, err := req.misp.Put(ctx, event)
	if err != nil {
		return err
	}
	verb := "Updated"
	if res.Created {
		verb = "Created"
	}
	_, _ = fmt.Fprintf(d.out, "%s MISP event %s (%s) for %s with %d attributes, none marked for detection; it is "+
		"not published\n", verb, res.EventID, event.Event.UUID, in.Subject, res.Attributes)
	return nil
}
