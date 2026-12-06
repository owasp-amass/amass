// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/org"
)

// An organization is known by more than the name it shows: its legal name,
// and the names it claims (Organization --id--> Identifier of the org_name
// or legal_name type), from any source, such as the name a merge kept when
// it showed the other one. A collector that searches an outside source by
// name searches each of them (SearchNames), so a merged organization's
// other name, often its current one, is not left unsearched.

// maxSearchNames bounds the names a collector searches an outside source
// for, for one organization.
const maxSearchNames = 3

// maxAcronymLetters is the longest single word read as an acronym of an
// organization's longer name ("RIT" beside "Rochester Institute of
// Technology"), which is not searched: an acronym names many organizations.
const maxAcronymLetters = 5

// Names returns the names the organization is known by, each once: the name
// it shows first, then its legal name, then the names it claims.
func Names(sess et.Session, orgent *dbt.Entity) []string {
	o, ok := orgent.Asset.(*org.Organization)
	if !ok {
		return nil
	}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" {
			return
		}
		for _, have := range out {
			if strings.EqualFold(have, n) {
				return
			}
		}
		out = append(out, n)
	}
	add(o.Name)
	add(o.LegalName)

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()
	edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "id")
	if err != nil {
		return out
	}
	for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		if id, ok := a.Asset.(*general.Identifier); ok &&
			(id.Type == general.OrganizationName || id.Type == general.LegalName) {
			add(id.ID)
		}
	}
	return out
}

// SearchNames returns the names to search an outside source for the
// organization: Names, without a name that is another written another way
// (the same semantics.OrgNameKey) or an acronym of a longer one, at most
// maxSearchNames, the shown name first.
func SearchNames(sess et.Session, orgent *dbt.Entity) []string {
	return searchNames(Names(sess, orgent))
}

func searchNames(names []string) []string {
	longer := false
	for _, n := range names {
		if len(strings.Fields(semantics.OrgNameKey(n))) > 1 {
			longer = true
		}
	}

	var out []string
	keys := map[string]bool{}
	for _, n := range names {
		key := semantics.OrgNameKey(n)
		words := strings.Fields(key)
		switch {
		case key == "" || keys[key]:
			continue
		case longer && len(words) == 1 && len([]rune(words[0])) <= maxAcronymLetters:
			// an acronym of a longer name
			continue
		}
		keys[key] = true
		out = append(out, n)
		if len(out) == maxSearchNames {
			break
		}
	}
	return out
}
