// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Record is one record of a DNS zone as a DNS provider's account lists
// it: the name it is published under, its type (A, CNAME, MX...) and,
// for an address record, the address. Hidden marks an address record
// whose address the provider does not publish, such as one a CDN answers
// for with its own addresses: its name is listed and its address is not.
type Record struct {
	Name, Type, Value string
	Hidden            bool
}

// ZoneInventory is the inventory of the zones a DNS provider's account
// holds: each zone as a domain, and every name a record is published
// under as a name, with the addresses its address records give it. What
// a record points at by name (a CNAME's target, an MX host) is another
// party's name, not the account's, and is left out.
func ZoneInventory(zones []string, records []Record) (File, error) {
	rows := make([]map[string]string, 0, len(zones)+len(records))
	for _, z := range zones {
		rows = append(rows, map[string]string{"zone": z})
	}
	for _, r := range records {
		row := map[string]string{"name": r.Name}
		switch strings.ToUpper(r.Type) {
		case "A", "AAAA":
			if !r.Hidden {
				row["address"] = r.Value
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return File{}, nil
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return File{}, err
	}
	return Read(bytes.NewReader(data), FormatJSON, nil)
}

// AddressInventory is the inventory of the public addresses and networks
// a cloud account holds: each address as an address, each prefix as a
// network. They are all the subject's (File.Owned): an account the user
// names is the subject's, wherever its addresses are.
func AddressInventory(addresses, networks []string) (File, error) {
	rows := make([]map[string]string, 0, len(addresses)+len(networks))
	for _, a := range addresses {
		rows = append(rows, map[string]string{"address": a})
	}
	for _, n := range networks {
		rows = append(rows, map[string]string{"network": n})
	}
	if len(rows) == 0 {
		return File{}, nil
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return File{}, err
	}
	f, err := Read(bytes.NewReader(data), FormatJSON, nil)
	f.Owned = true
	return f, err
}
