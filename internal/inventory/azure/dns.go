// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Zone is a DNS zone, by its resource ID and name.
type Zone struct {
	ID, Name string
}

// Record is a record set: its name, type and values, or for an alias,
// the ID of the resource it points at.
type Record struct {
	Name, Type string
	Values     []string
	Alias      string
}

// Snapshot is what a subscription publishes: its public zones and their
// records.
type Snapshot struct {
	Zones   []Zone
	Records []Record
}

// Read reads the subscription's public zones and their records. only,
// when not empty, names the zones read, by name.
func (c *Client) Read(ctx context.Context, only []string) (*Snapshot, error) {
	zones, err := c.Zones(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, z := range only {
		if z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), ".")); z != "" {
			wanted[z] = true
		}
	}
	s := &Snapshot{}
	for _, z := range zones {
		if len(wanted) > 0 && !wanted[z.Name] {
			continue
		}
		records, err := c.Records(ctx, z.ID)
		if err != nil {
			return nil, fmt.Errorf("azure zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the subscription's public DNS zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	path := "/subscriptions/" + c.account.Subscription + "/providers/Microsoft.Network/dnszones"
	err := c.list(ctx, path, dnsVersion, func(raw json.RawMessage) error {
		var page []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Properties struct {
				ZoneType string `json:"zoneType"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, z := range page {
			if strings.EqualFold(z.Properties.ZoneType, "Private") {
				continue
			}
			out = append(out, Zone{ID: z.ID, Name: strings.ToLower(strings.TrimSuffix(z.Name, "."))})
		}
		return nil
	})
	return out, err
}

// Records lists the record sets of a zone, by the zone's resource ID.
func (c *Client) Records(ctx context.Context, zoneID string) ([]Record, error) {
	if !strings.HasPrefix(zoneID, "/subscriptions/") || strings.ContainsAny(zoneID, "?#") {
		return nil, fmt.Errorf("%q is not a zone's resource ID", zoneID)
	}
	var out []Record
	err := c.list(ctx, zoneID+"/recordsets", dnsVersion, func(raw json.RawMessage) error {
		var page []struct {
			Type       string `json:"type"`
			Properties struct {
				FQDN     string `json:"fqdn"`
				ARecords []struct {
					Address string `json:"ipv4Address"`
				} `json:"ARecords"`
				AAAARecords []struct {
					Address string `json:"ipv6Address"`
				} `json:"AAAARecords"`
				CNAME struct {
					Name string `json:"cname"`
				} `json:"CNAMERecord"`
				Target struct {
					ID string `json:"id"`
				} `json:"targetResource"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, s := range page {
			typ := strings.ToUpper(s.Type[strings.LastIndex(s.Type, "/")+1:])
			r := Record{Name: strings.ToLower(strings.TrimSuffix(s.Properties.FQDN, ".")), Type: typ,
				Alias: s.Properties.Target.ID}
			for _, a := range s.Properties.ARecords {
				r.Values = append(r.Values, a.Address)
			}
			for _, a := range s.Properties.AAAARecords {
				r.Values = append(r.Values, a.Address)
			}
			if s.Properties.CNAME.Name != "" {
				r.Values = append(r.Values, s.Properties.CNAME.Name)
			}
			if r.Name != "" {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}
