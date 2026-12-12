// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/inventory/netbox"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	"github.com/owasp-amass/asset-db/repository"
)

// recordSender sends records to another system and reports how many it
// took (export.Sender).
type recordSender interface {
	Send(ctx context.Context, records []export.Record) (int, error)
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

// delivery is where an export's records go: the file named, which only
// its owner can read (the records say where an organization is weak), and
// the system send sends to (to names it in what is printed); with
// neither, out.
type delivery struct {
	format, path string
	send         recordSender
	to           string
	out, errout  io.Writer
}

// check refuses a format records are not written in.
func (d delivery) check() error {
	if d.format != export.FormatJSONL && d.format != export.FormatCSV {
		return fmt.Errorf("export format %q: use %s or %s", d.format, export.FormatJSONL, export.FormatCSV)
	}
	return nil
}

// deliver writes or sends the records, of one kind: columns are its CSV
// columns, and noun what it is called in what is printed (findings).
func (d delivery) deliver(ctx context.Context, columns []string, records []export.Record, noun string) error {
	if d.path == "" && d.send == nil {
		return export.Write(d.out, d.format, columns, records)
	}
	if d.path != "" {
		file, err := os.OpenFile(d.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := export.Write(file, d.format, columns, records); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	if d.send == nil {
		return nil
	}
	sent, err := d.send.Send(ctx, records)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(d.out, "Sent %d %s to %s\n", sent, noun, d.to)
	return err
}

// exportRequest is what an export was asked for.
type exportRequest struct {
	operation   string
	domain, org string
	since       string
	limits      lens.LensLimits
	// reconcile: the inventory file, the columns the user named and the
	// statuses that say an asset is out of use
	inventory, columns, retired string
	// from is the system reconcile reads the inventory from, in place of
	// a file; apply lets the inventory be put into NetBox
	from  string
	apply bool
	// netbox is the NetBox read or written, when one is, and
	// netboxOptions how objects are written there
	netbox        netboxAPI
	netboxOptions netbox.Options
}

// check refuses a request that asks for what its export does not do.
func (req exportRequest) check(d delivery) error {
	isInventory := req.operation == "export-inventory"
	reconcile := req.operation == "export-reconcile"
	switch {
	case d.to == netboxName && !isInventory:
		return errors.New("only amass export inventory goes to NetBox (-to netbox)")
	case req.apply && d.to != netboxName:
		return errors.New("-apply is for amass export inventory -to netbox")
	case d.format == netboxName && (!isInventory || d.to != "" || d.path == ""):
		return errors.New("-format netbox writes the files NetBox imports: use it with amass export inventory " +
			"and -o <directory>")
	case req.from != "" && !reconcile:
		return errors.New("-from is for amass export reconcile")
	case req.from != "" && req.from != netboxName:
		return fmt.Errorf("-from %q: an inventory can be read from %s", req.from, netboxName)
	case req.from != "" && req.inventory != "":
		return errors.New("use -inventory <file> or -from " + netboxName + ", not both")
	case reconcile && req.inventory == "" && req.from == "":
		return errors.New("amass export reconcile needs the inventory to compare with: -inventory <file>, or -from " +
			netboxName)
	}
	if d.format == netboxName {
		return nil
	}
	return d.check()
}

// runExport runs one export. The subject is resolved as a lens resolves
// it; a time is read as the changes lens reads -since.
func runExport(ctx context.Context, g groupGraph, req exportRequest, d delivery) error {
	if err := req.check(d); err != nil {
		return err
	}
	if req.operation == "export-findings" {
		return exportFindings(ctx, g, req.domain, req.org, req.limits, d)
	}
	all := req.operation == "export-reconcile" && strings.EqualFold(strings.TrimSpace(req.since), "all")
	var since time.Time
	if !all {
		var err error
		if since, err = parseSince(req.since, time.Now()); err != nil {
			return err
		}
	}
	root, err := groupRoot(ctx, g, req.domain, req.org)
	if err != nil {
		return err
	}
	switch req.operation {
	case "export-changes":
		return exportChanges(ctx, g, oamrepo.Catalog{}, root, since, req.limits, d)
	case "export-inventory":
		switch {
		case d.to == netboxName:
			return exportToNetBox(ctx, g, oamrepo.Catalog{}, root, req, d)
		case d.format == netboxName:
			return exportNetBoxFiles(ctx, g, oamrepo.Catalog{}, root, req, d)
		}
		return exportInventory(ctx, g, oamrepo.Catalog{}, root, req.limits, d)
	}
	if since.IsZero() && !all {
		since = lens.DefaultChangesSince()
	}
	return exportReconcile(ctx, g, oamrepo.Catalog{}, root, req, since, d)
}

// exportFindings delivers the findings of a domain (-d) or an organization
// (-org) as records, one for each asset: the findings the lenses give the
// attack-path planner, each with the attack step that uses it. It reads
// only.
func exportFindings(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits,
	d delivery) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if err := d.check(); err != nil {
		return err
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
	return d.deliver(ctx, export.FindingColumns(), export.Records(records), "findings")
}

// exportChanges delivers what changed in what root controls since a time
// (the lens's default window when it is zero) as records: one for each
// asset and relation that appeared or went quiet, and each crawled page
// that answers differently. It reads only, and says when the lens stopped
// early, since a feed that is partial looks like one that is whole.
func exportChanges(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, since time.Time,
	limits lens.LensLimits, d delivery) error {
	if err := d.check(); err != nil {
		return err
	}
	r, err := lens.FindChanges(lens.WithEveryChange(ctx), g, schema, root, since, limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "The changes are partial: the lens stopped early (%s)\n", r.Reason)
	}
	if r.AnswersCut {
		_, _ = fmt.Fprintf(d.errout, "Only the newest %d changed pages are given\n", len(r.Answers))
	}
	return d.deliver(ctx, export.ChangeColumns(), export.Records(r.ExportChanges(time.Now())), "changes")
}
