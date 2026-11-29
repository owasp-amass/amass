// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestCredentialSets(t *testing.T) {
	c := NewConfig()
	cs := c.CredentialSets()
	if before, after := cs.For("Shodan"); len(before) != 0 || after != DefaultCredentialSet || cs.Isolated() {
		t.Fatalf("without options.secrets: %v, %q", before, after)
	}

	c.Options[SecretsOption] = map[string]interface{}{"set": "acme", "fallback": "none",
		"sources": map[string]interface{}{"shodan": "acme-trial", "Censys": "acme"}}
	if err := c.loadSecretsSettings(c); err != nil {
		t.Fatal(err)
	}
	cs = c.CredentialSets()
	if before, after := cs.For("Shodan"); strings.Join(before, ",") != "acme-trial,acme" || after != "" {
		t.Errorf("Shodan: %v, %q", before, after)
	}
	if before, _ := cs.For("censys"); strings.Join(before, ",") != "acme" {
		t.Errorf("a source's set that is the session's set is looked in once: %v", before)
	}
	if before, _ := cs.For("VirusTotal"); strings.Join(before, ",") != "acme" || !cs.Isolated() {
		t.Errorf("VirusTotal: %v", before)
	}
}

func TestLoadSecretsSettingsRefusals(t *testing.T) {
	for _, bad := range []interface{}{
		"acme",
		map[string]interface{}{"set": "Acme"},
		map[string]interface{}{"set": "none"},
		map[string]interface{}{"fallback": "a b"},
		map[string]interface{}{"sources": []interface{}{"Shodan"}},
		map[string]interface{}{"sources": map[string]interface{}{"Shodan": 3}},
		map[string]interface{}{"roles": "x"},
	} {
		c := NewConfig()
		c.Options[SecretsOption] = bad
		if err := c.loadSecretsSettings(c); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if !ValidCredentialSet("acme_2-trial") || ValidCredentialSet(strings.Repeat("a", 65)) {
		t.Error("set name rules")
	}
}
