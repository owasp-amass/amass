// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
)

// PublicIP is a public IP address resource: the address it holds (none
// while it is dynamic and unattached), the DNS name Azure gives it, and
// whether anything uses it.
type PublicIP struct {
	Name, Address, FQDN string
	Attached            bool
}

// PublicAddresses is what a subscription holds on the internet: its
// public IP addresses and the public prefixes reserved for it.
type PublicAddresses struct {
	Addresses []PublicIP
	Prefixes  []string
}

// Addresses lists the subscription's public IP addresses and prefixes.
func (c *Client) Addresses(ctx context.Context) (*PublicAddresses, error) {
	out := &PublicAddresses{}
	base := "/subscriptions/" + c.account.Subscription + "/providers/Microsoft.Network/"
	err := c.list(ctx, base+"publicIPAddresses", ipVersion, func(raw json.RawMessage) error {
		var page []struct {
			Name       string `json:"name"`
			Properties struct {
				IPAddress       string          `json:"ipAddress"`
				IPConfiguration json.RawMessage `json:"ipConfiguration"`
				NATGateway      json.RawMessage `json:"natGateway"`
				DNSSettings     struct {
					FQDN string `json:"fqdn"`
				} `json:"dnsSettings"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, a := range page {
			p := a.Properties
			out.Addresses = append(out.Addresses, PublicIP{Name: a.Name, Address: p.IPAddress,
				FQDN: p.DNSSettings.FQDN, Attached: present(p.IPConfiguration) || present(p.NATGateway)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = c.list(ctx, base+"publicIPPrefixes", ipVersion, func(raw json.RawMessage) error {
		var page []struct {
			Properties struct {
				IPPrefix string `json:"ipPrefix"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, p := range page {
			if p.Properties.IPPrefix != "" {
				out.Prefixes = append(out.Prefixes, p.Properties.IPPrefix)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// present reports whether a field holds something.
func present(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}
