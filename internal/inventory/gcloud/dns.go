// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gcloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Zone is a managed zone: its name in the project and the domain it
// holds.
type Zone struct {
	ID, Name string
	Private  bool
}

// Record is a record set: its name, type and values.
type Record struct {
	Name, Type string
	Values     []string
}

// Snapshot is what a project publishes: its public zones and their
// records, and how many private zones were left out.
type Snapshot struct {
	Zones   []Zone
	Records []Record
	Private int
}

// Read reads the project's public zones and their records. only, when
// not empty, names the zones read, by the domain each holds.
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
		if z.Private {
			s.Private++
			continue
		}
		records, err := c.Records(ctx, z.ID)
		if err != nil {
			return nil, fmt.Errorf("google zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the project's managed zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	err := c.list(ctx, c.dnsAPI, "/projects/"+url.PathEscape(c.project)+"/managedZones", "managedZones",
		func(raw json.RawMessage) error {
			var page []struct {
				Name       string `json:"name"`
				DNSName    string `json:"dnsName"`
				Visibility string `json:"visibility"`
			}
			if err := json.Unmarshal(raw, &page); err != nil {
				return err
			}
			for _, z := range page {
				out = append(out, Zone{ID: z.Name, Name: strings.ToLower(strings.TrimSuffix(z.DNSName, ".")),
					Private: strings.EqualFold(z.Visibility, "private")})
			}
			return nil
		})
	return out, err
}

// Records lists the record sets of a managed zone, by its name in the
// project.
func (c *Client) Records(ctx context.Context, zone string) ([]Record, error) {
	var out []Record
	path := "/projects/" + url.PathEscape(c.project) + "/managedZones/" + url.PathEscape(zone) + "/rrsets"
	err := c.list(ctx, c.dnsAPI, path, "rrsets", func(raw json.RawMessage) error {
		var page []struct {
			Name    string   `json:"name"`
			Type    string   `json:"type"`
			RRDatas []string `json:"rrdatas"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, r := range page {
			out = append(out, Record{Name: strings.ToLower(strings.TrimSuffix(r.Name, ".")),
				Type: strings.ToUpper(r.Type), Values: r.RRDatas})
		}
		return nil
	})
	return out, err
}
