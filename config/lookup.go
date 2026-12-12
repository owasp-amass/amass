// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

// OwnerLookupOption, set to true, marks a session as an owner lookup: a
// session of its own that asks the registries for one asset's registration
// (collect.Manager.LookupOwner). The RDAP plugin runs no end-of-run owner
// pass in it.
const OwnerLookupOption = "owner_lookup"

// OwnerLookup reports whether the configuration is an owner lookup's.
func (c *Config) OwnerLookup() bool {
	if c == nil || c.Options == nil {
		return false
	}
	v, ok := c.Options[OwnerLookupOption].(bool)
	return ok && v
}

// SetOwnerLookup sets OwnerLookupOption.
func (c *Config) SetOwnerLookup(lookup bool) {
	if c.Options == nil {
		c.Options = make(map[string]interface{})
	}
	c.Options[OwnerLookupOption] = lookup
}
