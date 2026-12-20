// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// PropStatusComponent on the URL of a status page's home page is a component
// the page reports the status of.
const PropStatusComponent = semantics.StatusComponentProperty

// statusPage reads the public components list of a host that serves an
// Atlassian Statuspage page: a host whose stored CNAME names the page's code.
// Each component name is kept on the URL of the host's home page. The list
// does not say which components are third-party, so no vendor is drawn from
// it.
type statusPage struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.StatusPageFiles
}

// NewStatusPage returns the plugin that reads Statuspage component lists.
func NewStatusPage() et.Plugin {
	return &statusPage{
		name:   "Statuspage",
		source: &et.Source{Name: "Statuspage", Confidence: 90},
	}
}

func (s *statusPage) Name() string { return s.name }

func (s *statusPage) Start(r et.Registry) error {
	s.log = r.Log().WithGroup("plugin").With("name", s.name)
	s.catalog = semantics.WebFilesCatalog().StatusPage

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       s,
		Name:         s.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL)},
		EventType:    oam.Service,
		Callback:     s.check,
	}); err != nil {
		return err
	}

	s.log.Info("Plugin started")
	return nil
}

func (s *statusPage) Stop() { s.log.Info("Plugin stopped") }

func (s *statusPage) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.URL, s.source, s.name)
	if err != nil || host == "" {
		return err
	}
	code := s.pageCode(e, host)
	if code == "" {
		return nil
	}
	ck := support.NewWebCheck(e, s.source)
	defer ck.Done()

	origin := "https://" + host
	body, err := support.ProbeBody(e, host, origin+s.catalog.Path, s.catalog.MaxBytes)
	ck.Saw(err)
	if err != nil {
		return nil
	}
	group := slog.Group("plugin", "name", s.name, "handler", s.name+"-Handler")
	names, ok := statusComponents(body, code, s.catalog)
	if !ok {
		e.Session.Log().Debug("the host does not serve the status page its CNAME names", "host", host,
			"page", code, group)
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	ent := support.StoreHostFile(ctx, e.Session, origin+"/", host, s.source)
	if ent == nil {
		return nil
	}
	for _, n := range names {
		support.AddProperty(ctx, e.Session, ent, PropStatusComponent, n, s.source)
	}
	e.Session.Log().Info("status page read", "host", host, "page", code, "components", len(names), group)
	return nil
}

// pageCode returns the Statuspage page code a stored CNAME of host names
// (the statuspage account of dns_accounts.json), or "".
func (s *statusPage) pageCode(e *et.Event, host string) string {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	ents, err := e.Session.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1,
		dbt.ContentFilters{"name": host})
	if err != nil || len(ents) != 1 {
		return ""
	}
	edges, err := e.Session.DB().OutgoingEdges(ctx, ents[0], time.Time{}, "dns_record")
	if err != nil || len(edges) == 0 {
		return ""
	}
	var cnames []*dbt.Edge
	for _, edge := range edges {
		if r, ok := edge.Relation.(*oamdns.BasicDNSRelation); ok && r.Header.RRType == int(dns.TypeCNAME) {
			cnames = append(cnames, edge)
		}
	}
	ends := amassdb.EdgeEnds(ctx, e.Session.DB(), cnames, false)
	for _, edge := range cnames {
		if to, ok := ends[edge.ToEntity.ID]; ok {
			if fq, ok := to.Asset.(*oamdns.FQDN); ok {
				if code := semantics.DNSAccountOf(s.catalog.Provider, semantics.DNSAccountCNAME, fq.Name); code != "" {
					return code
				}
			}
		}
	}
	return ""
}

// statusComponents returns the component names of a Statuspage components
// list, and whether the list is the page whose code is code. Names have
// their whitespace collapsed; an empty, repeated or overlong name is
// skipped, and at most c.MaxComponents are returned.
func statusComponents(body []byte, code string, c semantics.StatusPageFiles) ([]string, bool) {
	var doc struct {
		Page struct {
			ID string `json:"id"`
		} `json:"page"`
		Components []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	if json.Unmarshal(body, &doc) != nil || !strings.EqualFold(strings.TrimSpace(doc.Page.ID), code) {
		return nil, false
	}

	var names []string
	seen := map[string]bool{}
	for _, comp := range doc.Components {
		n := strings.Join(strings.Fields(comp.Name), " ")
		if n == "" || len(n) > c.MaxNameLength || seen[strings.ToLower(n)] {
			continue
		}
		seen[strings.ToLower(n)] = true
		names = append(names, n)
		if len(names) == c.MaxComponents {
			break
		}
	}
	return names, true
}
