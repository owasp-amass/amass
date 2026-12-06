// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

type shodan struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewShodan returns the Shodan DNS API data source plugin.
func NewShodan() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &shodan{
		name:   "Shodan",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "Shodan",
			Confidence: 80,
		},
	}
}

func (s *shodan) Name() string {
	return s.name
}

func (s *shodan) Start(r et.Registry) error {
	s.log = r.Log().WithGroup("plugin").With("name", s.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       s,
		Name:         s.name + "-Handler",
		Position:     39,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     s.check,
	}); err != nil {
		return err
	}

	s.log.Info("Plugin started")
	return nil
}

func (s *shodan) Stop() {
	if s.log != nil {
		s.log.Info("Plugin stopped")
	}
}

func (s *shodan) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	ds := e.Session.Config().GetDataSourceConfig(s.name)
	if ds == nil || len(ds.Creds) == 0 {
		return nil
	}

	var keys []string
	for _, cr := range ds.Creds {
		if cr != nil && cr.Apikey != "" {
			keys = append(keys, cr.Apikey)
		}
	}
	if len(keys) == 0 {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), s.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, s.source, since) {
		names = append(names, s.query(e, fqdn.Name, keys)...)
		support.MarkAssetMonitored(e.Session, e.Entity, s.source)
	}

	if len(names) > 0 {
		s.process(e, names)
	}
	return nil
}

type shodanDomainResponse struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
	More       bool     `json:"more"`
	Data       []struct {
		Subdomain string `json:"subdomain"`
		Type      string `json:"type"`
		Value     string `json:"value"`
	} `json:"data"`
}

func (s *shodan) query(e *et.Event, name string, keys []string) []*dbt.Entity {
	const maxPages = 10
	subs := stringset.New()
	defer subs.Close()

	for _, key := range keys {
		success := false

		for page := 1; page <= maxPages; page++ {
			if err := s.rlimit.Wait(e.Session.Ctx()); err != nil {
				break
			}
			e.Session.NetSem().Acquire()

			reqURL := fmt.Sprintf("https://api.shodan.io/dns/domain/%s?key=%s&page=%d",
				url.PathEscape(name), url.QueryEscape(key), page)
			ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
			resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
				URL:    reqURL,
				Header: amasshttp.Header{"Accept": []string{"application/json"}},
			})
			cancel()
			e.Session.NetSem().Release()
			if err != nil || resp == nil || resp.Body == "" {
				break
			}

			parsed, more, ok := parseShodanDomainResponse(name, resp.Body)
			if !ok {
				break
			}
			success = true

			for _, d := range parsed {
				if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: d}, 0); conf > 0 {
					subs.Insert(d)
				}
			}

			if !more {
				break
			}
		}

		if success {
			break
		}
	}

	return s.store(e, subs.Slice())
}

func parseShodanDomainResponse(baseDomain, body string) ([]string, bool, bool) {
	if strings.TrimSpace(body) == "" {
		return nil, false, false
	}

	var result shodanDomainResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, false, false
	}
	if result.Domain == "" && len(result.Subdomains) == 0 && len(result.Data) == 0 {
		return nil, false, false
	}

	base := strings.ToLower(strings.Trim(strings.TrimSpace(baseDomain), "."))
	if base == "" {
		base = strings.ToLower(strings.Trim(strings.TrimSpace(result.Domain), "."))
	}

	subs := stringset.New()
	defer subs.Close()

	addLabelOrFQDN := func(raw string) {
		val := strings.TrimSpace(amassdns.RemoveAsteriskLabel(raw))
		if val == "" || val == "@" {
			return
		}
		if base != "" && !strings.HasSuffix(strings.ToLower(val), "."+base) && !strings.EqualFold(val, base) {
			val = val + "." + base
		}
		val = strings.ToLower(strings.Trim(val, "."))
		if val != "" {
			subs.Insert(val)
		}
	}

	for _, sub := range result.Subdomains {
		addLabelOrFQDN(sub)
	}
	for _, rec := range result.Data {
		addLabelOrFQDN(rec.Subdomain)
		if rec.Type == "CNAME" || rec.Type == "NS" || rec.Type == "MX" || rec.Type == "PTR" {
			target := strings.ToLower(strings.Trim(strings.TrimSpace(amassdns.RemoveAsteriskLabel(rec.Value)), "."))
			if target != "" {
				subs.Insert(target)
			}
		}
	}

	return subs.Slice(), result.More, true
}

func (s *shodan) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, s.source, s.name, s.name+"-Handler")
}

func (s *shodan) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, s.source)
}
