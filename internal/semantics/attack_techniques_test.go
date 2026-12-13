// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"encoding/json"
	"slices"
	"testing"
)

// The attack-path rules cite MITRE ATT&CK as attack_techniques.json has
// it: only a technique listed there, which ATT&CK has neither revoked nor
// deprecated, by the name given there, and under a tactic the technique
// belongs to; or the rule's own tactic, by its ID. Nothing is listed that
// no rule cites, so that the table is what was checked and no more.
func TestAttackRulesCiteATTACKAsItIs(t *testing.T) {
	var table struct {
		Version    string `json:"attack_version"`
		Techniques map[string]struct {
			Name    string   `json:"name"`
			Tactics []string `json:"tactics"`
		} `json:"techniques"`
		Tactics map[string]string `json:"tactics"`
	}
	if err := json.Unmarshal(File("attack_techniques.json"), &table); err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Rules []struct {
			ID         string `json:"id"`
			Tactic     string `json:"tactic"`
			Techniques []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"techniques"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(File("attack_rules.json"), &catalog); err != nil {
		t.Fatal(err)
	}
	if table.Version == "" || len(table.Techniques) == 0 || len(catalog.Rules) == 0 {
		t.Fatalf("ATT&CK %q, %d techniques, %d rules", table.Version, len(table.Techniques), len(catalog.Rules))
	}

	cited := map[string]bool{}
	for _, r := range catalog.Rules {
		for _, c := range r.Techniques {
			cited[c.ID] = true
			if tactic, ok := table.Tactics[c.ID]; ok {
				if tactic != c.Name || tactic != r.Tactic {
					t.Errorf("rule %s cites the tactic %s as %q under %q; ATT&CK %s calls it %q", r.ID, c.ID, c.Name,
						r.Tactic, table.Version, tactic)
				}
				continue
			}
			listed, ok := table.Techniques[c.ID]
			switch {
			case !ok:
				t.Errorf("rule %s cites %s, which the table of ATT&CK %s does not list: it may be revoked", r.ID, c.ID,
					table.Version)
			case listed.Name != c.Name:
				t.Errorf("rule %s calls %s %q; ATT&CK %s calls it %q", r.ID, c.ID, c.Name, table.Version, listed.Name)
			case !slices.Contains(listed.Tactics, r.Tactic):
				t.Errorf("rule %s cites %s under %s; in ATT&CK %s it belongs to %v", r.ID, c.ID, r.Tactic,
					table.Version, listed.Tactics)
			}
		}
	}
	for id := range table.Techniques {
		if !cited[id] {
			t.Errorf("the table lists %s, which no rule cites", id)
		}
	}
	for id := range table.Tactics {
		if !cited[id] {
			t.Errorf("the table lists the tactic %s, which no rule cites", id)
		}
	}
}
