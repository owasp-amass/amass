// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wikidata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// The forward direction of the Wikidata plugin: for an in-scope Organization it
// resolves the org to a Wikidata entity and records that entity's official
// websites (P856) as Organization --website--> URL --domain--> FQDN. Those
// domains are candidate horizontal apexes the related-domains lens surfaces for
// review; this handler never changes scope (ai-design-principles.md, principles
// 10 & 13). Uses the Wikidata REST API (wbsearchentities + EntityData), unlike
// the reverse domain->org handler which uses SPARQL.

type websiteHandler struct {
	name   string
	plugin *wikidata
}

func (h *websiteHandler) check(e *et.Event) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return nil
	}
	// Horizontal discovery only runs when scope expansion is allowed.
	if !e.Session.Config().Widens() || strings.TrimSpace(o.Name) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.URL), h.plugin.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, h.plugin.source, since) {
		return nil
	}

	plugin := slog.Group("plugin", "name", h.plugin.name, "handler", h.name)
	// each name the organization is known by, such as the current name a
	// merge kept beside the one it shows
	var sites []string
	for _, name := range org.SearchNames(e.Session, e.Entity) {
		found, err := h.plugin.officialWebsites(e, name)
		if err != nil {
			// not marked as checked: the organization is asked about again,
			// later in this session and by the next one
			e.Session.Log().Info("official website search failed", "org", name, "error", err.Error(), plugin)
			support.RetryHandler(e, h.name, h.check)
			return nil
		}
		for _, s := range found {
			if !slices.Contains(sites, s) {
				sites = append(sites, s)
			}
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, h.plugin.source)

	e.Session.Log().Info("official website search answered", "org", o.Name, "websites", len(sites), plugin)
	if len(sites) > 0 {
		h.plugin.storeWebsites(e, e.Entity, sites)
		support.OrgEvidenceStored(e.Session, e.Entity)
	}
	return nil
}

// officialWebsites resolves an organization name to a Wikidata entity and
// returns its official-website (P856) URLs. No entity of that name is an
// answer with no websites; a request that fails, or is refused, is an error.
func (w *wikidata) officialWebsites(e *et.Event, name string) ([]string, error) {
	_ = support.WaitLimit(e.Session.Ctx(), w.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	search, err := w.get(ctx, e, searchURL+url.QueryEscape(name))
	if err != nil {
		return nil, fmt.Errorf("entity search: %w", err)
	}
	qid := parseWikidataQID(search)
	if qid == "" {
		return nil, nil
	}

	entity, err := w.get(ctx, e, entityURL+qid+".json")
	if err != nil {
		return nil, fmt.Errorf("entity %s: %w", qid, err)
	}
	return parseOfficialWebsites(entity, qid), nil
}

// The Wikidata addresses the forward direction asks: the entity search by
// name, and one entity's statements.
const (
	searchURL = "https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json&language=en&type=item&search="
	entityURL = "https://www.wikidata.org/wiki/Special:EntityData/"
)

// get returns the body of a 200 answer from Wikidata, asked for under the
// plugin's own User-Agent.
func (w *wikidata) get(ctx context.Context, e *et.Event, u string) (string, error) {
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: u, Header: agent})
	switch {
	case err != nil:
		return "", err
	case resp == nil:
		return "", errors.New("no answer")
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// parseWikidataQID returns the top wbsearchentities match's entity id.
func parseWikidataQID(body string) string {
	var r struct {
		Search []struct {
			ID string `json:"id"`
		} `json:"search"`
	}
	if json.Unmarshal([]byte(body), &r) != nil || len(r.Search) == 0 {
		return ""
	}
	return r.Search[0].ID
}

// parseOfficialWebsites returns the official-website (P856) URLs from a Wikidata
// EntityData JSON response for the given entity id.
func parseOfficialWebsites(body, qid string) []string {
	var data struct {
		Entities map[string]struct {
			Claims map[string][]struct {
				Mainsnak struct {
					Datavalue struct {
						Value json.RawMessage `json:"value"`
					} `json:"datavalue"`
				} `json:"mainsnak"`
			} `json:"claims"`
		} `json:"entities"`
	}
	if json.Unmarshal([]byte(body), &data) != nil {
		return nil
	}
	ent, ok := data.Entities[qid]
	if !ok {
		return nil
	}

	var out []string
	seen := make(map[string]bool)
	for _, claim := range ent.Claims["P856"] {
		var site string
		if json.Unmarshal(claim.Mainsnak.Datavalue.Value, &site) != nil {
			continue
		}
		site = strings.TrimSpace(site)
		if site == "" || seen[site] {
			continue
		}
		seen[site] = true
		out = append(out, site)
	}
	return out
}

// storeWebsites records the organization's official websites as
// Organization --website--> URL --domain--> FQDN, tagged Wikidata.
func (w *wikidata) storeWebsites(e *et.Event, orgent *dbt.Entity, sites []string) {
	for _, site := range sites {
		org.LinkWebsite(e.Session, orgent, site, support.URLHost(site), w.source)
	}
}
