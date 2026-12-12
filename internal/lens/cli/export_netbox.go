// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/netbox"
)

// netboxName names NetBox in -to, -from and -format, and its settings in
// the configuration (options.export.netbox).
const netboxName = "netbox"

// netboxSource is the name NetBox's API token is stored under: amass
// secrets set -set export NetBox apikey.
const netboxSource = "NetBox"

// netboxSettings are the settings of options.export.netbox: where the
// instance is, the registry autonomous systems are filed under there, and
// the tag that marks what Amass creates.
var netboxSettings = []string{"url", "rir", "tag"}

// netboxAPI is the NetBox read or written (netbox.Client).
type netboxAPI interface {
	Read(ctx context.Context) (*netbox.Snapshot, error)
	Apply(ctx context.Context, p netbox.Plan, opt netbox.Options) (netbox.Result, error)
}

// netboxSystem is NetBox as a system of record.
type netboxSystem struct {
	api netboxAPI
	opt netbox.Options
}

// newNetBoxSystem makes NetBox from its settings: the tag named there, or
// the default one, which import files leave out since an import fails on
// a tag NetBox does not have.
func newNetBoxSystem(settings map[string]string, secret secretOf, connect bool) (inventorySystem, error) {
	if err := checkSettings(netboxName, settings, netboxSettings); err != nil {
		return nil, err
	}
	s := netboxSystem{opt: netbox.Options{Tag: netbox.DefaultTag, RIR: settings["rir"],
		Description: netbox.DefaultDescription}}
	if tag := settings["tag"]; tag != "" {
		s.opt.Tag, s.opt.TagInFiles = tag, true
	}
	if !connect {
		return s, nil
	}
	token, err := secret(netboxSource, "apikey")
	if err != nil {
		return nil, err
	}
	client, err := netbox.New(settings["url"], token)
	if err != nil {
		return nil, err
	}
	s.api = client
	return s, nil
}

func (s netboxSystem) label() string { return "NetBox" }

func (s netboxSystem) read(ctx context.Context) (inventory.File, error) {
	snapshot, err := s.api.Read(ctx)
	if err != nil {
		return inventory.File{}, err
	}
	return snapshot.Inventory()
}

// notes says what NetBox is not given, and why: autonomous systems with
// no registry to file them under, and names with no address of the
// subject's own to be the DNS name of.
func (s netboxSystem) notes(plan netbox.Plan) []string {
	var notes []string
	if n := len(plan.ASNs); n > 0 && s.opt.RIR == "" {
		notes = append(notes, fmt.Sprintf("%d autonomous systems are left out: NetBox files each under a registry; "+
			"name it as NetBox does in options.export.%s.rir", n, netboxName))
	}
	if plan.Unplaced > 0 {
		notes = append(notes, fmt.Sprintf("%d names are left out: they point at no address of the subject's own, "+
			"and NetBox keeps a name only as an address's DNS name", plan.Unplaced))
	}
	return notes
}

func (s netboxSystem) writeFiles(dir string, held inventory.Held) ([]string, []string, error) {
	plan := netbox.Wanted(held)
	files, err := netbox.WriteFiles(dir, plan, s.opt)
	if err != nil {
		return files, nil, err
	}
	asns := len(plan.ASNs)
	if s.opt.RIR == "" {
		asns = 0
	}
	notes := []string{fmt.Sprintf("%d addresses, %d networks, %d autonomous systems. Import them in NetBox in the "+
		"order: networks, addresses, autonomous systems.", len(plan.Addresses), len(plan.Prefixes), asns)}
	return files, append(notes, s.notes(plan)...), nil
}

// push shows what NetBox lacks; with apply it creates that, and sets the
// DNS names NetBox has left empty. It changes nothing else in NetBox and
// deletes nothing.
func (s netboxSystem) push(ctx context.Context, held inventory.Held, apply bool, out io.Writer) ([]string, error) {
	snapshot, err := s.api.Read(ctx)
	if err != nil {
		return nil, err
	}
	missing := netbox.Wanted(held).Missing(snapshot)
	notes := s.notes(missing)
	plan := missing
	if s.opt.RIR == "" {
		// NetBox takes no autonomous system without its registry
		plan.ASNs = nil
	}

	for _, a := range plan.Addresses {
		line := "  create address " + a.Address
		if a.DNSName != "" {
			line += " (" + a.DNSName + ")"
		}
		_, _ = fmt.Fprintln(out, line)
	}
	for _, prefix := range plan.Prefixes {
		_, _ = fmt.Fprintln(out, "  create network "+prefix)
	}
	for _, asn := range plan.ASNs {
		_, _ = fmt.Fprintln(out, "  create autonomous system "+asn)
	}
	for _, f := range plan.Fills {
		_, _ = fmt.Fprintf(out, "  set DNS name %s on %s\n", f.DNSName, f.Address)
	}

	todo := len(plan.Addresses) + len(plan.Prefixes) + len(plan.ASNs) + len(plan.Fills)
	switch {
	case todo == 0:
		_, err = fmt.Fprintln(out, "NetBox already holds what Amass holds that it has a place for.")
		return notes, err
	case !apply:
		_, err = fmt.Fprintf(out, "%d addresses, %d networks and %d autonomous systems to create; %d DNS names to "+
			"set. Nothing was changed in NetBox: add -apply to do it.\n", len(plan.Addresses), len(plan.Prefixes),
			len(plan.ASNs), len(plan.Fills))
		return notes, err
	}

	res, err := s.api.Apply(ctx, plan, s.opt)
	done := fmt.Sprintf("Created %d addresses, %d networks and %d autonomous systems in NetBox; set %d DNS names",
		res.Addresses, res.Prefixes, res.ASNs, res.Fills)
	if res.TagCreated {
		done += fmt.Sprintf("; made the tag %q", s.opt.Tag)
	}
	_, _ = fmt.Fprintln(out, done+".")
	return notes, err
}
