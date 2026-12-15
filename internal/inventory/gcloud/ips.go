// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gcloud

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

// ExternalIP is an external address of a project: the address, what
// holds it (a reserved address, an instance or a forwarding rule, by
// name), and whether anything uses a reserved one.
type ExternalIP struct {
	Address, Holder, Kind string
	Attached              bool
}

// The kinds of holder an external address has.
const (
	KindReserved   = "reserved"
	KindInstance   = "instance"
	KindForwarding = "forwarding-rule"
)

// Addresses lists the project's external addresses in every region:
// the reserved ones, those of its instances, and those of its external
// forwarding rules (its load balancers).
func (c *Client) Addresses(ctx context.Context) ([]ExternalIP, error) {
	var out []ExternalIP
	project := "/projects/" + url.PathEscape(c.project) + "/aggregated/"

	err := c.list(ctx, c.computeAPI, project+"addresses", "items", func(raw json.RawMessage) error {
		var scopes map[string]struct {
			Addresses []struct {
				Name        string   `json:"name"`
				Address     string   `json:"address"`
				AddressType string   `json:"addressType"`
				Users       []string `json:"users"`
			} `json:"addresses"`
		}
		if err := json.Unmarshal(raw, &scopes); err != nil {
			return err
		}
		for _, scope := range scopes {
			for _, a := range scope.Addresses {
				if strings.EqualFold(a.AddressType, "EXTERNAL") && a.Address != "" {
					out = append(out, ExternalIP{Address: a.Address, Holder: a.Name, Kind: KindReserved,
						Attached: len(a.Users) > 0})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	err = c.list(ctx, c.computeAPI, project+"instances", "items", func(raw json.RawMessage) error {
		var scopes map[string]struct {
			Instances []struct {
				Name       string `json:"name"`
				Interfaces []struct {
					Access []struct {
						NATIP string `json:"natIP"`
					} `json:"accessConfigs"`
					IPv6 []struct {
						External string `json:"externalIpv6"`
					} `json:"ipv6AccessConfigs"`
				} `json:"networkInterfaces"`
			} `json:"instances"`
		}
		if err := json.Unmarshal(raw, &scopes); err != nil {
			return err
		}
		for _, scope := range scopes {
			for _, in := range scope.Instances {
				for _, nic := range in.Interfaces {
					for _, a := range nic.Access {
						if a.NATIP != "" {
							out = append(out, ExternalIP{Address: a.NATIP, Holder: in.Name, Kind: KindInstance, Attached: true})
						}
					}
					for _, a := range nic.IPv6 {
						if a.External != "" {
							out = append(out, ExternalIP{Address: a.External, Holder: in.Name, Kind: KindInstance,
								Attached: true})
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	err = c.list(ctx, c.computeAPI, project+"forwardingRules", "items", func(raw json.RawMessage) error {
		var scopes map[string]struct {
			Rules []struct {
				Name      string `json:"name"`
				IPAddress string `json:"IPAddress"`
				Scheme    string `json:"loadBalancingScheme"`
			} `json:"forwardingRules"`
		}
		if err := json.Unmarshal(raw, &scopes); err != nil {
			return err
		}
		for _, scope := range scopes {
			for _, r := range scope.Rules {
				if strings.HasPrefix(strings.ToUpper(r.Scheme), "EXTERNAL") && r.IPAddress != "" {
					out = append(out, ExternalIP{Address: r.IPAddress, Holder: r.Name, Kind: KindForwarding,
						Attached: true})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
