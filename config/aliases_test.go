// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// options.organization_aliases is read relative to the configuration file,
// reaches the engine with the configuration, and fails the configuration
// when the file is missing or malformed.
func TestAliasSettings(t *testing.T) {
	dir := t.TempDir()
	good := `{"aliases": [{"alias": "Acme College", "unique_id": "acme university:1", "source": "test"}]}`
	if err := os.WriteFile(filepath.Join(dir, "aliases.json"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"aliases": [{"alias": "x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	c := NewConfig()
	c.Filepath = filepath.Join(dir, "config.yaml")
	c.Options = map[string]interface{}{AliasesOption: "aliases.json"}
	if err := c.loadAliasSettings(c); err != nil {
		t.Fatal(err)
	}
	if len(c.OrganizationAliases) != 1 || c.OrganizationAliases[0].UniqueID != "acme university:1" {
		t.Fatalf("aliases = %+v", c.OrganizationAliases)
	}

	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var sent Config
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.OrganizationAliases) != 1 {
		t.Errorf("aliases over JSON = %+v", sent.OrganizationAliases)
	}

	for _, v := range []interface{}{"missing.json", "bad.json", 3, ""} {
		c := NewConfig()
		c.Filepath = filepath.Join(dir, "config.yaml")
		c.Options = map[string]interface{}{AliasesOption: v}
		if err := c.loadAliasSettings(c); err == nil {
			t.Errorf("%v: no error", v)
		}
	}
	if err := NewConfig().loadAliasSettings(NewConfig()); err != nil {
		t.Errorf("unset: %v", err)
	}
}
