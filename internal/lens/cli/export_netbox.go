// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory/netbox"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	"github.com/owasp-amass/asset-db/repository"
)

// netboxName names NetBox in -to, -from and -format, and its settings in
// the configuration (options.export.netbox).
const netboxName = "netbox"

// netboxSource is the name NetBox's API token is stored under: amass
// secrets set -set export NetBox apikey.
const netboxSource = "NetBox"

// netboxAPI is the NetBox an export reads or writes (netbox.Client).
type netboxAPI interface {
	Read(ctx context.Context) (*netbox.Snapshot, error)
	Apply(ctx context.Context, p netbox.Plan, opt netbox.Options) (netbox.Result, error)
}

// netboxSettings are the settings of options.export.netbox: where the
// instance is, the registry autonomous systems are filed under there, and
// the tag that marks what Amass creates.
var netboxSettings = []string{"url", "rir", "tag"}

// netboxOptions says how objects are written, from the configuration: the
// tag named there, or the default one, which import files leave out since
// an import fails on a tag NetBox does not have.
func netboxOptions(cfg *config.Config) netbox.Options {
	settings := cfg.ExportSettings(netboxName)
	opt := netbox.Options{Tag: netbox.DefaultTag, RIR: settings["rir"], Description: netbox.DefaultDescription}
	if tag := settings["tag"]; tag != "" {
		opt.Tag, opt.TagInFiles = tag, true
	}
	return opt
}

// netboxClient makes the client for the NetBox the configuration names,
// with its API token: in the export credential set of the database's
// encrypted store, or else in the environment.
func netboxClient(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (*netbox.Client, error) {
	settings := cfg.ExportSettings(netboxName)
	for name := range settings {
		known := false
		for _, s := range netboxSettings {
			known = known || s == name
		}
		if !known {
			return nil, fmt.Errorf("options.export.%s accepts %s, not %s", netboxName,
				strings.Join(netboxSettings, ", "), name)
		}
	}
	key, err := secrets.LoadKey(lookup)
	if err != nil {
		return nil, err
	}
	token, _, err := secrets.Value(secrets.Open(repo, key), environ, export.CredentialSet, netboxSource, "apikey")
	if err != nil {
		return nil, err
	}
	return netbox.New(settings["url"], token)
}

// exportNetBoxFiles writes what root holds that NetBox has a place for as
// the files NetBox's own import reads, in the directory named. It reads
// the database and writes only those files.
func exportNetBoxFiles(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	plan := netbox.Wanted(r.Held)
	files, err := netbox.WriteFiles(d.path, plan, req.netboxOptions)
	if err != nil {
		return err
	}
	for _, file := range files {
		_, _ = fmt.Fprintf(d.out, "Wrote %s\n", file)
	}
	if len(files) == 0 {
		_, _ = fmt.Fprintln(d.out, "Nothing to write: Amass holds no addresses, networks or autonomous systems for it")
	}
	_, _ = fmt.Fprintf(d.out, "%d addresses, %d networks, %d autonomous systems. Import them in NetBox in the order: "+
		"networks, addresses, autonomous systems.\n", len(plan.Addresses), len(plan.Prefixes), netboxASNs(plan, req))
	writeNetBoxNotes(d.errout, r, plan, req)
	return nil
}

// exportToNetBox compares what root holds with what NetBox holds and
// shows what NetBox lacks; with -apply it creates that, and sets the DNS
// names NetBox has left empty. It changes nothing else in NetBox, deletes
// nothing, and without -apply only reads.
func exportToNetBox(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	if req.netbox == nil {
		return errors.New("netbox is not set up")
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	snapshot, err := req.netbox.Read(ctx)
	if err != nil {
		return err
	}
	missing := netbox.Wanted(r.Held).Missing(snapshot)
	plan := missing
	if req.netboxOptions.RIR == "" {
		// NetBox takes no autonomous system without its registry
		plan.ASNs = nil
	}

	for _, a := range plan.Addresses {
		line := "  create address " + a.Address
		if a.DNSName != "" {
			line += " (" + a.DNSName + ")"
		}
		_, _ = fmt.Fprintln(d.out, line)
	}
	for _, prefix := range plan.Prefixes {
		_, _ = fmt.Fprintln(d.out, "  create network "+prefix)
	}
	for _, asn := range plan.ASNs {
		_, _ = fmt.Fprintln(d.out, "  create autonomous system "+asn)
	}
	for _, f := range plan.Fills {
		_, _ = fmt.Fprintf(d.out, "  set DNS name %s on %s\n", f.DNSName, f.Address)
	}
	writeNetBoxNotes(d.errout, r, missing, req)

	todo := len(plan.Addresses) + len(plan.Prefixes) + len(plan.ASNs) + len(plan.Fills)
	summary := fmt.Sprintf("%d addresses, %d networks and %d autonomous systems to create; %d DNS names to set",
		len(plan.Addresses), len(plan.Prefixes), len(plan.ASNs), len(plan.Fills))
	switch {
	case todo == 0:
		_, err = fmt.Fprintf(d.out, "NetBox already holds what Amass holds for %s that it has a place for.\n",
			graph.AssetLabel(root))
		return err
	case !req.apply:
		_, err = fmt.Fprintf(d.out, "%s. Nothing was changed in NetBox: add -apply to do it.\n", summary)
		return err
	}

	res, err := req.netbox.Apply(ctx, plan, req.netboxOptions)
	done := fmt.Sprintf("Created %d addresses, %d networks and %d autonomous systems in NetBox; set %d DNS names",
		res.Addresses, res.Prefixes, res.ASNs, res.Fills)
	if res.TagCreated {
		done += fmt.Sprintf("; made the tag %q", req.netboxOptions.Tag)
	}
	_, _ = fmt.Fprintln(d.out, done+".")
	return err
}

// netboxASNs is how many autonomous systems a plan puts into NetBox: none
// without the registry NetBox files them under.
func netboxASNs(plan netbox.Plan, req exportRequest) int {
	if req.netboxOptions.RIR == "" {
		return 0
	}
	return len(plan.ASNs)
}

// writeNetBoxNotes says what of the subject NetBox was not given, and why.
func writeNetBoxNotes(w io.Writer, r lens.InventoryReport, plan netbox.Plan, req exportRequest) {
	if r.Truncated {
		_, _ = fmt.Fprintf(w, "The inventory is partial: the lens stopped early (%s)\n", r.Reason)
	}
	if n := len(plan.ASNs); n > 0 && req.netboxOptions.RIR == "" {
		_, _ = fmt.Fprintf(w, "%d autonomous systems are left out: NetBox files each under a registry; name it as "+
			"NetBox does in options.export.%s.rir\n", n, netboxName)
	}
	if plan.Unplaced > 0 {
		_, _ = fmt.Fprintf(w, "%d names are left out: they point at no address of the subject's own, and NetBox "+
			"keeps a name only as an address's DNS name\n", plan.Unplaced)
	}
}
