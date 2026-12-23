// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"testing"

	oam "github.com/owasp-amass/open-asset-model"
)

// Every relation an asset takes its standing through is one the model
// defines between those types, so no rule is left on a name it dropped.
func TestStandingRulesNameRelationsOfTheModel(t *testing.T) {
	defined := func(from oam.AssetType, label string, to oam.AssetType) bool {
		for _, rtype := range oam.RelationList {
			if oam.ValidRelationship(from, label, rtype, to) {
				return true
			}
		}
		return false
	}
	for typ, rules := range Standing().Inherit {
		for _, r := range rules {
			for _, from := range r.From {
				for _, label := range r.Labels {
					src, dst := oam.AssetType(from), oam.AssetType(typ)
					if r.Outgoing {
						src, dst = dst, src
					}
					if !defined(src, label, dst) {
						t.Errorf("standing.json: the model defines no %s --%s--> %s", src, label, dst)
					}
				}
			}
		}
	}
}
