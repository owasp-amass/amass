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
// it. A rule's tactic is one of ATT&CK's. A rule cites only a technique
// the table lists, which ATT&CK has neither revoked nor deprecated, by
// the name given there, whichever tactics the technique belongs to; or
// its own tactic, by ID. A technique's tactics are ATT&CK's too, and no
// technique is listed that no rule cites, so that the table is what was
// checked and no more.
func TestAttackRulesCiteATTACKAsItIs(t *testing.T) {
	table := ATTACK()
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
	if len(catalog.Rules) == 0 {
		t.Fatal("no rules")
	}
	var tactics []string
	for _, name := range table.Tactics {
		tactics = append(tactics, name)
	}

	cited := map[string]bool{}
	for _, r := range catalog.Rules {
		if !slices.Contains(tactics, r.Tactic) {
			t.Errorf("rule %s is of the tactic %q, which ATT&CK %s does not have", r.ID, r.Tactic, table.Version)
		}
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
			}
		}
	}
	for id, listed := range table.Techniques {
		if !cited[id] {
			t.Errorf("the table lists %s, which no rule cites", id)
		}
		if len(listed.Tactics) == 0 {
			t.Errorf("the table gives %s no tactic", id)
		}
		for _, tactic := range listed.Tactics {
			if !slices.Contains(tactics, tactic) {
				t.Errorf("the table puts %s under %q, which ATT&CK %s does not have", id, tactic, table.Version)
			}
		}
	}
}
