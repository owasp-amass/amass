// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"errors"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/org"
)

// NameMatch checks if the provided organization entity matches any of the given names.
func NameMatch(sess et.Session, orgent *dbt.Entity, names []string) ([]string, []string, bool) {
	var found bool
	var exact, partial []string

	if orgent == nil || len(names) == 0 {
		return exact, partial, found
	}

	if _, ok := orgent.Asset.(*org.Organization); !ok {
		return exact, partial, found
	}

	orgnames := Names(sess, orgent)
	for _, name := range names {
		var isExact, isNear bool
		for _, orgname := range orgnames {
			e, n := semantics.OrgNameMatch(orgname, name)
			isExact, isNear = isExact || e, isNear || n
		}
		switch {
		case isExact:
			exact = append(exact, name)
		case isNear:
			partial = append(partial, name)
		}
	}
	found = len(exact) > 0 || len(partial) > 0

	return exact, partial, found
}

func orgsWithSameNames(sess et.Session, names []string) ([]*dbt.Entity, error) {
	var idents []*dbt.Entity
	ctx, cancel := context.WithTimeout(sess.Ctx(), 2*time.Minute)
	defer cancel()

	// Name claims keep the name as each source wrote it, and callers pass
	// either that or the normalized lower-case name, so both forms are
	// looked up.
	var forms []string
	for _, n := range names {
		if n == "" {
			continue
		}
		graph.AddUnique(&forms, n)
		graph.AddUnique(&forms, strings.ToLower(n))
	}
	for _, name := range forms {
		for _, idType := range []string{general.OrganizationName, general.LegalName} {
			if assets, err := sess.DB().FindEntitiesByContent(ctx, oam.Identifier, time.Time{}, 0, dbt.ContentFilters{
				"unique_id": idType + ":" + name,
			}); err == nil {
				for _, a := range assets {
					if _, ok := a.Asset.(*general.Identifier); ok {
						idents = append(idents, a)
					}
				}
			}
		}
	}

	var orgents []*dbt.Entity
	for _, ident := range idents {
		if edges, err := sess.DB().IncomingEdges(ctx, ident, time.Time{}, "id"); err == nil {
			for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, true) {
				if _, ok := a.Asset.(*org.Organization); ok {
					orgents = append(orgents, a)
				}
			}
		}
	}

	if len(orgents) == 0 {
		return nil, errors.New("no matching organizations were found")
	}
	return orgents, nil
}
