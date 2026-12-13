// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	"encoding/json"
	"sync"
)

// AttackTechnique is a MITRE ATT&CK technique as ATT&CK has it: its name,
// written after its parent's for a sub-technique, and the tactics it
// belongs to.
type AttackTechnique struct {
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

// AttackTable is MITRE ATT&CK as the attack-path rules cite it
// (attack_techniques.json): the version it was taken from, every tactic
// by its ID, and the techniques the rules cite by theirs.
type AttackTable struct {
	License    string                     `json:"_license"`
	About      string                     `json:"_about"`
	Version    string                     `json:"attack_version"`
	Tactics    map[string]string          `json:"tactics"`
	Techniques map[string]AttackTechnique `json:"techniques"`
}

var loadAttackTable = sync.OnceValue(func() AttackTable {
	var table AttackTable
	dec := json.NewDecoder(bytes.NewReader(File("attack_techniques.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&table); err != nil {
		panic("attack_techniques.json: " + err.Error())
	}
	if table.Version == "" || len(table.Tactics) == 0 || len(table.Techniques) == 0 {
		panic("attack_techniques.json: attack_version, tactics and techniques are required")
	}
	return table
})

// ATTACK returns MITRE ATT&CK as the attack-path rules cite it. A
// technique's tactics are read from here, never from the rule that cites
// it: a step of one tactic can use a technique of another.
func ATTACK() AttackTable { return loadAttackTable() }
