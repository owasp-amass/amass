// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// AliasesOption names the curated organization aliases file:
// options.organization_aliases, a path relative to the configuration file
// or absolute, of a JSON file of documented trade or historic names, each
// pointing at an organization's unique_id (graph.LoadOrganizationAliases).
// The engine, the lenses and the MCP server read organizations' names with
// them; nothing creates an organization from an alias.
const AliasesOption = "organization_aliases"

// loadAliasSettings reads the file options.organization_aliases names into
// OrganizationAliases. A file that is missing or malformed fails the
// configuration rather than being skipped.
func (c *Config) loadAliasSettings(cfg *Config) error {
	raw, ok := c.Options[AliasesOption]
	if !ok || raw == nil {
		return nil
	}
	path, ok := raw.(string)
	if !ok || path == "" {
		return fmt.Errorf("%s must be the path of an aliases file", AliasesOption)
	}

	abs, err := c.AbsPathFromConfigDir(path)
	if err != nil {
		return fmt.Errorf("%s: %w", AliasesOption, err)
	}
	f, err := os.Open(abs)
	if err != nil {
		return fmt.Errorf("%s: %w", AliasesOption, err)
	}
	defer func() { _ = f.Close() }()

	aliases, err := graph.LoadOrganizationAliases(f)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", AliasesOption, abs, err)
	}
	c.OrganizationAliases = aliases
	return nil
}
