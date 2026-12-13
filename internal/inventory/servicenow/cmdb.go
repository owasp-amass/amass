// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servicenow

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// DefaultTable is the table read when none is named: the base table of
// every class of configuration item.
const DefaultTable = "cmdb_ci"

// readFields are the fields read of each record: those every class of
// configuration item has.
var readFields = []string{"sys_id", "name", "fqdn", "ip_address", "install_status", "company", "sys_class_name"}

// The tables of software and of certificates, read with the fields only
// they have: a package's version, and a certificate's serial number and
// the end of its validity.
const (
	SoftwareTable    = "cmdb_ci_spkg"
	CertificateTable = "cmdb_ci_certificate"
)

// Snapshot is what an instance's CMDB holds of the kinds Amass compares.
type Snapshot struct {
	names     map[string]bool
	addresses map[string]bool
	networks  map[string]bool
	// rows are the records as an inventory's rows.
	rows []map[string]string
}

// Read reads the tables' records: each one's name, FQDN, IP address,
// install status and company, and from the tables of software and of
// certificates (SoftwareTable, CertificateTable) a package's version and
// a certificate's serial number and expiry. No table named reads
// DefaultTable. It only reads.
func (c *Client) Read(ctx context.Context, tables []string) (*Snapshot, error) {
	if len(tables) == 0 {
		tables = []string{DefaultTable}
	}
	s := &Snapshot{names: map[string]bool{}, addresses: map[string]bool{}, networks: map[string]bool{}}
	// the row of each record read, by its ID
	at := map[string]int{}
	for _, table := range tables {
		fields, display := readFields, "true"
		switch table {
		case SoftwareTable:
			fields, display = append(append([]string{}, readFields...), "version"), "all"
		case CertificateTable:
			fields, display = append(append([]string{}, readFields...), "serial_number", "valid_to"), "all"
		}
		records, err := c.table(ctx, table, fields, display)
		if err != nil {
			return nil, err
		}
		for _, r := range records {
			id := text(r["sys_id"])
			// a record of a class is in its parent's table too: its own
			// table, with the fields only it has, says more
			i, seen := at[id]
			if seen && id != "" && table != SoftwareTable && table != CertificateTable {
				continue
			}
			if row := classRow(table, r); row != nil {
				if seen && id != "" {
					s.rows[i] = row
				} else {
					at[id] = len(s.rows)
					s.rows = append(s.rows, row)
				}
				continue
			}
			if id != "" {
				at[id] = len(s.rows)
			}
			name, fqdn, address := text(r["name"]), text(r["fqdn"]), text(r["ip_address"])
			row := map[string]string{"fqdn": fqdn, "ip_address": address, "status": text(r["install_status"]),
				"company": text(r["company"])}
			// a record's name is a host name, an address or a network
			// when it reads as one, and otherwise a label
			if key, ok := inventory.Key(inventory.Network, name); ok {
				s.networks[key] = true
				row["network"] = name
			} else {
				row["name"] = name
			}
			for _, v := range []string{name, fqdn} {
				if key, ok := inventory.Key(inventory.Name, v); ok {
					s.names[key] = true
				}
			}
			for _, v := range []string{name, address} {
				if key, ok := inventory.Key(inventory.Address, v); ok && !strings.Contains(v, "/") {
					s.addresses[key] = true
				}
			}
			s.rows = append(s.rows, row)
		}
	}
	return s, nil
}

// classRow is the row of a record read from the table of software or of
// certificates: a product with its version, or a certificate with when
// it expires, as stored and so in UTC. Any other table's record has none.
func classRow(table string, r map[string]any) map[string]string {
	row := map[string]string{"status": text(r["install_status"]), "company": text(r["company"])}
	switch table {
	case SoftwareTable:
		row["software"], row["version"] = text(r["name"]), stored(r["version"])
	case CertificateTable:
		row["certificate"], row["expires"] = text(r["serial_number"]), stored(r["valid_to"])
	default:
		return nil
	}
	return row
}

// Inventory gives what was read as an inventory to reconcile: each
// record's names and address with its install status and company. A row's
// number is the record's place in what was read.
func (s *Snapshot) Inventory() (inventory.File, error) {
	if len(s.rows) == 0 {
		return inventory.File{}, nil
	}
	data, err := json.Marshal(s.rows)
	if err != nil {
		return inventory.File{}, err
	}
	return inventory.Read(bytes.NewReader(data), inventory.FormatJSON, nil)
}

// Plan is what would be put into the CMDB: the subject's own names,
// addresses and networks.
type Plan struct {
	Names     []string
	Addresses []string
	Networks  []string
}

// Count is how many items a plan has.
func (p Plan) Count() int { return len(p.Names) + len(p.Addresses) + len(p.Networks) }

// Wanted is everything Amass holds for a subject that the CMDB has a class
// for: its names, its own addresses and its networks. An address a name
// points at that the subject does not hold (a provider's) is left out.
func Wanted(held inventory.Held) Plan {
	var p Plan
	for _, it := range held.Items {
		if it.Derived {
			continue
		}
		switch it.Kind {
		case inventory.Name:
			p.Names = append(p.Names, it.Key)
		case inventory.Address:
			p.Addresses = append(p.Addresses, it.Key)
		case inventory.Network:
			p.Networks = append(p.Networks, it.Key)
		}
	}
	sort.Strings(p.Names)
	sort.Strings(p.Addresses)
	sort.Strings(p.Networks)
	return p
}

// Missing is the part of a plan the CMDB was read to hold nothing of: a
// name no record has as its name or FQDN, an address no record has, a
// network no record is named for.
func (p Plan) Missing(s *Snapshot) Plan {
	var out Plan
	for _, name := range p.Names {
		if !s.names[name] {
			out.Names = append(out.Names, name)
		}
	}
	for _, address := range p.Addresses {
		if !s.addresses[address] {
			out.Addresses = append(out.Addresses, address)
		}
	}
	for _, network := range p.Networks {
		if !s.networks[network] {
			out.Networks = append(out.Networks, network)
		}
	}
	return out
}

// Options say how items are written.
type Options struct {
	// Source is the discovery source items are given the engine under. It
	// must be one the instance lists; an instance lists none of the name
	// until its administrator adds it.
	Source string
	// NameClass, AddressClass and NetworkClass are the classes names,
	// addresses and networks are created in; NoClass leaves a kind out.
	NameClass, AddressClass, NetworkClass string
	// Description is written on what is created.
	Description string
}

// The defaults, and the class name that leaves a kind out.
const (
	DefaultSource       = "Amass"
	DefaultNameClass    = "cmdb_ci_dns_name"
	DefaultAddressClass = "cmdb_ci_ip_address"
	DefaultNetworkClass = "cmdb_ci_ip_network"
	DefaultDescription  = "Found by OWASP Amass"
	NoClass             = "none"
)

// withDefaults fills what the options leave empty.
func (o Options) withDefaults() Options {
	fill := func(v *string, d string) {
		if strings.TrimSpace(*v) == "" {
			*v = d
		}
	}
	fill(&o.Source, DefaultSource)
	fill(&o.NameClass, DefaultNameClass)
	fill(&o.AddressClass, DefaultAddressClass)
	fill(&o.NetworkClass, DefaultNetworkClass)
	return o
}

// item is one item of a plan: the class it goes in, what kind it is and
// what names it.
type item struct {
	class, kind, value string
}

// items are a plan's items, a kind whose class is NoClass left out.
func (p Plan) items(opt Options) []item {
	var out []item
	add := func(class, kind string, values []string) {
		if strings.EqualFold(class, NoClass) {
			return
		}
		for _, v := range values {
			out = append(out, item{class, kind, v})
		}
	}
	add(opt.NameClass, "name", p.Names)
	add(opt.AddressClass, "address", p.Addresses)
	add(opt.NetworkClass, "network", p.Networks)
	return out
}

// Without is a plan without the kinds the options leave out.
func (p Plan) Without(opt Options) Plan {
	opt = opt.withDefaults()
	if strings.EqualFold(opt.NameClass, NoClass) {
		p.Names = nil
	}
	if strings.EqualFold(opt.AddressClass, NoClass) {
		p.Addresses = nil
	}
	if strings.EqualFold(opt.NetworkClass, NoClass) {
		p.Networks = nil
	}
	return p
}

// WriteFiles writes a plan as CSV files an import set loads, one for each
// class that the plan has any items for, named for the class, in a
// directory it makes, and returns their paths. The columns are named as
// the class's fields are, so a transform map can map them by name. Only
// their owner can read the files.
func WriteFiles(dir string, p Plan, opt Options) ([]string, error) {
	opt = opt.withDefaults()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	byClass := map[string][]item{}
	var classes []string
	for _, it := range p.items(opt) {
		if _, ok := byClass[it.class]; !ok {
			classes = append(classes, it.class)
		}
		byClass[it.class] = append(byClass[it.class], it)
	}
	var written []string
	for _, class := range classes {
		path := filepath.Join(dir, "servicenow-"+class+".csv")
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return written, err
		}
		w := csv.NewWriter(file)
		_ = w.Write([]string{"name", "ip_address", "short_description", "discovery_source"})
		for _, it := range byClass[class] {
			address := ""
			if it.kind == "address" {
				address = it.value
			}
			_ = w.Write([]string{it.value, address, opt.Description, opt.Source})
		}
		w.Flush()
		if err := w.Error(); err != nil {
			_ = file.Close()
			return written, err
		}
		if err := file.Close(); err != nil {
			return written, err
		}
		written = append(written, path)
	}
	return written, nil
}

// Result counts what the engine did with what it was given.
type Result struct {
	// Created is how many items became new records; Matched how many the
	// engine matched to records it already had (by its own rules, which
	// can know of records the read did not); Unchanged how many it took
	// and changed nothing for.
	Created, Matched, Unchanged int
	// Errors are what the engine said of items it did not take.
	Errors []string
}

// maxErrors bounds the errors a result keeps.
const maxErrors = 20

// Apply gives a plan's items to the Identification and Reconciliation
// Engine, a batch a request, each with the source it comes from and a key
// of its own, so that the engine knows it again. The plan should be one
// made against what the CMDB holds (Plan.Missing). It stops at the first
// request refused and reports what was done before it.
func (c *Client) Apply(ctx context.Context, p Plan, opt Options) (Result, error) {
	opt = opt.withDefaults()
	var res Result
	items := p.items(opt)
	for start := 0; start < len(items); start += batchSize {
		batch := items[start:min(start+batchSize, len(items))]
		payload := make([]map[string]any, 0, len(batch))
		for _, it := range batch {
			values := map[string]any{"name": it.value}
			if it.kind == "address" {
				values["ip_address"] = it.value
			}
			if opt.Description != "" {
				values["short_description"] = opt.Description
			}
			payload = append(payload, map[string]any{"className": it.class, "values": values,
				"sys_object_source_info": map[string]any{"source_name": opt.Source,
					"source_native_key": it.kind + ":" + it.value}})
		}
		answer, err := c.do(ctx, http.MethodPost, "identifyreconcile", url.Values{"sysparm_data_source": {opt.Source}},
			map[string]any{"items": payload})
		if err != nil {
			return res, fmt.Errorf("after %d of %d: %w", start, len(items), err)
		}
		var out struct {
			Result struct {
				Items []struct {
					Operation string `json:"operation"`
					Errors    []struct {
						Error   string `json:"error"`
						Message string `json:"message"`
					} `json:"errors"`
				} `json:"items"`
			} `json:"result"`
		}
		if err := json.Unmarshal(answer, &out); err != nil {
			return res, fmt.Errorf("after %d of %d: servicenow's answer could not be read, so what it did is not "+
				"known: %w", start, len(items), err)
		}
		for i, done := range out.Result.Items {
			operation := strings.ToUpper(done.Operation)
			switch {
			case len(done.Errors) > 0:
				if len(res.Errors) < maxErrors && i < len(batch) {
					res.Errors = append(res.Errors, fmt.Sprintf("%s %s: %s %s", batch[i].kind, batch[i].value,
						done.Errors[0].Error, done.Errors[0].Message))
				}
			case strings.HasPrefix(operation, "INSERT"):
				res.Created++
			case strings.HasPrefix(operation, "UPDATE"):
				res.Matched++
			default:
				res.Unchanged++
			}
		}
	}
	return res, nil
}
