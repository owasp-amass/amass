// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	"github.com/owasp-amass/asset-db/repository"
)

// inventorySystem is a system of record (an IPAM, a CMDB) that an
// inventory is read from, put into, or written import files for. It is
// named in -from, -to and -format, and set up in the configuration's
// options.export.<name>.
type inventorySystem interface {
	// label is the system's name as it is written.
	label() string
	// read reads what the system holds, to reconcile with. It only
	// reads.
	read(ctx context.Context) (inventory.File, error)
	// writeFiles writes what is held that the system has a place for as
	// the files its own import reads, in a directory, and returns their
	// paths and what there is to say of what was left out.
	writeFiles(dir string, held inventory.Held) (files, notes []string, err error)
	// push compares what is held with what the system holds and prints
	// what the system lacks; with apply it creates that. It returns what
	// there is to say of what was left out.
	push(ctx context.Context, held inventory.Held, apply bool, out io.Writer) (notes []string, err error)
}

// secretOf reads one secret of a system: a field of the name its
// credentials are stored under.
type secretOf func(source, field string) (string, error)

// systemMaker makes a system from its settings in the configuration.
// Without connect it needs no credentials: it will only write files.
type systemMaker func(settings map[string]string, secret secretOf, connect bool) (inventorySystem, error)

// inventorySystems are the systems of record, by the name each is given
// in -from, -to and -format.
var inventorySystems = map[string]systemMaker{
	jiraAssetsName: newJiraAssetsSystem,
	netboxName:     newNetBoxSystem,
	servicenowName: newServiceNowSystem,
}

// systemNames lists the systems of record.
func systemNames() []string {
	names := make([]string, 0, len(inventorySystems))
	for name := range inventorySystems {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// knownSystem reports whether name names a system of record.
func knownSystem(name string) bool {
	_, ok := inventorySystems[name]
	return ok
}

// exportSecrets gives the secrets of what exports send to and read from:
// each in the export credential set of the database's encrypted store, or
// else in the environment. None is read from a flag or the configuration.
func exportSecrets(repo repository.Repository, lookup func(string) (string, bool), environ []string) (secretOf, error) {
	key, err := secrets.LoadKey(lookup)
	if err != nil {
		return nil, err
	}
	store := secrets.Open(repo, key)
	return func(source, field string) (string, error) {
		value, _, err := secrets.Value(store, environ, export.CredentialSet, source, field)
		return value, err
	}, nil
}

// newInventorySystem makes the system of record named, from the
// configuration's options.export.<name> and, when it is to be connected
// to, its stored credentials.
func newInventorySystem(name string, cfg *config.Config, repo repository.Repository,
	lookup func(string) (string, bool), environ []string, connect bool) (inventorySystem, error) {
	maker, ok := inventorySystems[name]
	if !ok {
		return nil, fmt.Errorf("%q is not a system an inventory is read from or put into: use %s", name,
			strings.Join(systemNames(), ", "))
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	return maker(cfg.ExportSettings(name), secret, connect)
}

// checkSettings refuses a setting a system does not have.
func checkSettings(system string, settings map[string]string, known []string) error {
	for name := range settings {
		found := false
		for _, k := range known {
			found = found || k == name
		}
		if !found {
			return fmt.Errorf("options.export.%s accepts %s, not %s", system, strings.Join(known, ", "), name)
		}
	}
	return nil
}

// exportSystemFiles writes what root holds that the system has a place
// for as the files the system's own import reads, in the directory named.
// It reads the database and writes only those files.
func exportSystemFiles(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	if req.system == nil {
		return fmt.Errorf("%s is not set up", d.format)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	files, notes, err := req.system.writeFiles(d.path, r.Held)
	if err != nil {
		return err
	}
	for _, file := range files {
		_, _ = fmt.Fprintf(d.out, "Wrote %s\n", file)
	}
	if len(files) == 0 {
		_, _ = fmt.Fprintf(d.out, "Nothing to write: Amass holds nothing for %s that %s has a place for\n",
			graph.AssetLabel(root), req.system.label())
	}
	writeSystemNotes(d.errout, r, notes)
	return nil
}

// exportToSystem compares what root holds with what the system holds and
// shows what the system lacks; with -apply it creates that. Without
// -apply it only reads.
func exportToSystem(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	if req.system == nil {
		return fmt.Errorf("%s is not set up", d.to)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	notes, err := req.system.push(ctx, r.Held, req.apply, d.out)
	writeSystemNotes(d.errout, r, notes)
	return err
}

// writeSystemNotes says what of the subject a system was not given, and
// why.
func writeSystemNotes(w io.Writer, r lens.InventoryReport, notes []string) {
	if r.Truncated {
		_, _ = fmt.Fprintf(w, "The inventory is partial: the lens stopped early (%s)\n", r.Reason)
	}
	for _, note := range notes {
		_, _ = fmt.Fprintln(w, note)
	}
}
