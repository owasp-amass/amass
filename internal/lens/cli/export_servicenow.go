// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/servicenow"
)

// servicenowName names ServiceNow in -to, -from and -format, and its
// settings in the configuration (options.export.servicenow).
const servicenowName = "servicenow"

// servicenowSource is the name ServiceNow's credentials are stored under:
// amass secrets set -set export ServiceNow username (and password), or an
// OAuth token as apikey.
const servicenowSource = "ServiceNow"

// The settings of amass export tickets: the table tickets are kept in
// (incident when it is not set), and the state and resolution code a
// ticket whose findings are gone is closed with (none: never closed).
const (
	servicenowTicketTable = "ticket_table"
	servicenowCloseState  = "ticket_close_state"
	servicenowCloseCode   = "ticket_close_code"
)

// servicenowSettings are the settings of options.export.servicenow: where
// the instance is, the tables read, the discovery source items are given
// under, the class each kind is created in, and those of tickets.
var servicenowSettings = []string{"url", "tables", "source", "name_class", "address_class", "network_class",
	servicenowTicketTable, servicenowCloseState, servicenowCloseCode}

// servicenowAPI is the ServiceNow read or written (servicenow.Client).
type servicenowAPI interface {
	Read(ctx context.Context, tables []string) (*servicenow.Snapshot, error)
	Apply(ctx context.Context, p servicenow.Plan, opt servicenow.Options) (servicenow.Result, error)
}

// servicenowSystem is a ServiceNow CMDB as a system of record.
type servicenowSystem struct {
	api    servicenowAPI
	tables []string
	opt    servicenow.Options
}

// newServiceNowSystem makes ServiceNow from its settings.
func newServiceNowSystem(settings map[string]string, secret secretOf, connect bool) (inventorySystem, error) {
	if err := checkSettings(servicenowName, settings, servicenowSettings); err != nil {
		return nil, err
	}
	s := servicenowSystem{opt: servicenow.Options{Source: settings["source"], NameClass: settings["name_class"],
		AddressClass: settings["address_class"], NetworkClass: settings["network_class"],
		Description: servicenow.DefaultDescription}}
	for _, table := range strings.Split(settings["tables"], ",") {
		if table = strings.TrimSpace(table); table != "" {
			s.tables = append(s.tables, table)
		}
	}
	if !connect {
		return s, nil
	}
	client, err := connectServiceNow(settings, secret)
	if err != nil {
		return nil, err
	}
	s.api = client
	return s, nil
}

// connectServiceNow makes the client of the instance the settings name,
// with its stored credentials: an OAuth token, or a user's name and
// password.
func connectServiceNow(settings map[string]string, secret secretOf) (*servicenow.Client, error) {
	var auth servicenow.Auth
	var err error
	if auth.Token, err = secret(servicenowSource, "apikey"); err != nil {
		return nil, err
	}
	if auth.Username, err = secret(servicenowSource, "username"); err != nil {
		return nil, err
	}
	if auth.Password, err = secret(servicenowSource, "password"); err != nil {
		return nil, err
	}
	return servicenow.New(settings["url"], auth)
}

func (s servicenowSystem) label() string { return "ServiceNow" }

func (s servicenowSystem) read(ctx context.Context) (inventory.File, error) {
	snapshot, err := s.api.Read(ctx, s.tables)
	if err != nil {
		return inventory.File{}, err
	}
	return snapshot.Inventory()
}

func (s servicenowSystem) writeFiles(dir string, held inventory.Held) ([]string, []string, error) {
	plan := servicenow.Wanted(held).Without(s.opt)
	files, err := servicenow.WriteFiles(dir, plan, s.opt)
	if err != nil {
		return files, nil, err
	}
	return files, []string{fmt.Sprintf("%d names, %d addresses, %d networks: one file for each class, to load as an "+
		"import set and map to the class of its name.", len(plan.Names), len(plan.Addresses), len(plan.Networks))}, nil
}

// push shows what the CMDB was read to lack; with apply it gives that, and
// only that, to ServiceNow's Identification and Reconciliation Engine,
// which decides by the instance's rules whether each becomes a new record.
// Nothing the CMDB was read to hold is sent, and nothing is deleted.
func (s servicenowSystem) push(ctx context.Context, held inventory.Held, apply bool, out io.Writer) ([]string, error) {
	snapshot, err := s.api.Read(ctx, s.tables)
	if err != nil {
		return nil, err
	}
	plan := servicenow.Wanted(held).Missing(snapshot).Without(s.opt)
	for _, name := range plan.Names {
		_, _ = fmt.Fprintln(out, "  create name "+name)
	}
	for _, address := range plan.Addresses {
		_, _ = fmt.Fprintln(out, "  create address "+address)
	}
	for _, network := range plan.Networks {
		_, _ = fmt.Fprintln(out, "  create network "+network)
	}

	switch {
	case plan.Count() == 0:
		_, err = fmt.Fprintln(out, "ServiceNow already holds what Amass holds that it has a class for.")
		return nil, err
	case !apply:
		_, err = fmt.Fprintf(out, "%d names, %d addresses and %d networks the CMDB holds no record of. Nothing was "+
			"sent to ServiceNow: add -apply to give them to its engine, which decides by its own rules whether each "+
			"becomes a new record.\n", len(plan.Names), len(plan.Addresses), len(plan.Networks))
		return nil, err
	}

	res, err := s.api.Apply(ctx, plan, s.opt)
	_, _ = fmt.Fprintf(out, "ServiceNow created %d records, matched %d to records it already had and left %d "+
		"unchanged.\n", res.Created, res.Matched, res.Unchanged)
	var notes []string
	for _, e := range res.Errors {
		notes = append(notes, "ServiceNow did not take "+e)
	}
	return notes, err
}
