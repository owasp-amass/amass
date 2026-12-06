// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gleif

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/adrg/strutil"
	"github.com/adrg/strutil/metrics"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

type fuzzyCompletions struct {
	name   string
	plugin *gleif
}

func (fc *fuzzyCompletions) check(e *et.Event) error {
	_, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return errors.New("failed to extract the Organization asset")
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.Identifier), fc.plugin.name)
	if err != nil {
		return err
	}

	var id *dbt.Entity
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, fc.plugin.source, since) {
		id = fc.lookup(e, e.Entity, since)
	} else {
		id = fc.query(e, e.Entity)
		support.MarkAssetMonitored(e.Session, e.Entity, fc.plugin.source)
		if id != nil {
			support.OrgEvidenceStored(e.Session, e.Entity)
		}
	}

	if id != nil {
		fc.process(e, e.Entity, id)
	}
	return nil
}

func (fc *fuzzyCompletions) lookup(e *et.Event, orgent *dbt.Entity, since time.Time) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	if edges, err := e.Session.DB().OutgoingEdges(ctx, orgent, since, "id"); err == nil {
		for edge, a := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, false) {
			if !support.Sourced(ctx, e.Session, edge, since, fc.plugin.source) {
				continue
			}
			if id, ok := a.Asset.(*oamgen.Identifier); ok && id != nil && id.Type == oamgen.LEICode {
				return a
			}
		}
	}
	return nil
}

func (fc *fuzzyCompletions) query(e *et.Event, orgent *dbt.Entity) *dbt.Entity {
	var conf int
	var rec *LEIRecord

	if leient := fc.plugin.orgEntityToLEI(e, orgent); leient != nil {
		lei := leient.Asset.(*oamgen.Identifier)

		if r, err := GLEIFGetLEIRecord(e.Session.Ctx(), e.Session.Clients().General, lei.ID); err == nil {
			rec = r
			conf = 100
		}
	}

	// each name the organization is known by, the name it shows first,
	// until one finds its record
	for _, name := range org.SearchNames(e.Session, orgent) {
		if rec != nil {
			break
		}
		result, err := GLEIFSearchFuzzyCompletions(e.Session.Ctx(), e.Session.Clients().General, name)
		if err != nil {
			if !errors.Is(err, errNoResults) {
				e.Session.Log().Error("GLEIF name search failed", "org", name, "error", err,
					slog.Group("plugin", "name", fc.plugin.name, "handler", fc.name))
				return nil
			}
			continue
		}

		m := make(map[string]string)
		for _, d := range result.Data {
			if d.Type == "fuzzycompletions" && d.Relationships.LEIRecords.Data.Type == "lei-records" {
				key := strings.ToLower(d.Attributes.Value)
				m[key] = d.Relationships.LEIRecords.Data.ID
			}
		}
		rec, conf = filterFuzzyCompletions(e, orgent, name, m)
	}

	if rec == nil {
		e.Session.Log().Info("no LEI record found for organization",
			"org", orgent.ID, slog.Group("plugin", "name", fc.plugin.name, "handler", fc.name))
		return nil
	}

	return fc.store(e, orgent, rec, conf)
}

// filterFuzzyCompletions picks the LEI record from a name search that the
// organization's names and stored locations support, with its confidence.
func filterFuzzyCompletions(e *et.Event, orgent *dbt.Entity, brand string, m map[string]string) (*LEIRecord, int) {
	o := orgent.Asset.(*oamorg.Organization)

	var names []string
	for k := range m {
		names = append(names, k)
	}
	if len(names) == 0 {
		return nil, 0
	}

	exact, partial, found := org.NameMatch(e.Session, orgent, names)
	if !found {
		return nil, 0
	}

	swg := metrics.NewSmithWatermanGotoh()
	swg.CaseSensitive = false
	swg.GapPenalty = -0.1
	swg.Substitution = metrics.MatchMismatch{
		Match:    1,
		Mismatch: -0.5,
	}

	var cands []leiCandidate
	for _, match := range exact {
		if r, err := GLEIFGetLEIRecord(e.Session.Ctx(), e.Session.Clients().General, m[match]); err == nil {
			cands = append(cands, leiCandidate{name: match, rec: r, exact: true, sim: 1, unique: len(exact) == 1})
		}
	}
	for _, match := range partial {
		if !strings.Contains(strings.ToLower(match), strings.ToLower(brand)) {
			continue
		}
		if r, err := GLEIFGetLEIRecord(e.Session.Ctx(), e.Session.Clients().General, m[match]); err == nil {
			cands = append(cands, leiCandidate{name: match, rec: r, sim: strutil.Similarity(o.Name, match, swg),
				unique: len(partial) == 1})
		}
	}

	var brands []string
	for _, n := range []string{o.Name, o.LegalName} {
		if b := brandForm(n); b != "" {
			brands = append(brands, b)
		}
	}

	return chooseLEIRecord(brands, orgLocEvidence(e, orgent), cands)
}

func (fc *fuzzyCompletions) store(e *et.Event, orgent *dbt.Entity, rec *LEIRecord, conf int) *dbt.Entity {
	fc.plugin.updateOrgFromLEIRecord(e, orgent, rec, conf)

	ident, err := fc.plugin.createLEIFromRecord(e, orgent, rec, conf)
	if err != nil {
		e.Session.Log().Error("failed to create the LEI Identifier from the record", "error", err,
			slog.Group("plugin", "name", fc.plugin.name, "handler", fc.name))
		return nil
	}

	return ident
}

func (fc *fuzzyCompletions) process(e *et.Event, orgent, ident *dbt.Entity) {
	id := ident.Asset.(*oamgen.Identifier)

	_ = e.Dispatcher.DispatchEvent(&et.Event{
		Name:    id.UniqueID,
		Entity:  ident,
		Session: e.Session,
	})

	o := orgent.Asset.(*oamorg.Organization)
	e.Session.Log().Info("relationship discovered", "from", o.Name, "relation", "id",
		"to", id.UniqueID, slog.Group("plugin", "name", fc.plugin.name, "handler", fc.name))
}
