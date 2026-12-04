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

type c99 struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewC99 returns the C99 Subdomain Finder API data source plugin.
func NewC99() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &c99{
		name:   "C99",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "C99",
			Confidence: 80,
		},
	}
}

func (c *c99) Name() string {
	return c.name
}

func (c *c99) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       c,
		Name:         c.name + "-Handler",
		Position:     26,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *c99) Stop() {
	if c.log != nil {
		c.log.Info("Plugin stopped")
	}
}

func (c *c99) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	ds := e.Session.Config().GetDataSourceConfig(c.name)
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

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), c.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, c.source, since) {
		names = append(names, c.query(e, fqdn.Name, keys)...)
		support.MarkAssetMonitored(e.Session, e.Entity, c.source)
	}

	if len(names) > 0 {
		c.process(e, names)
	}
	return nil
}

func (c *c99) query(e *et.Event, name string, keys []string) []*dbt.Entity {
	subs := stringset.New()
	defer subs.Close()

	for _, key := range keys {
		if err := c.rlimit.Wait(e.Session.Ctx()); err != nil {
			break
		}
		e.Session.NetSem().Acquire()

		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
		reqURL := fmt.Sprintf("https://api.c99.nl/subdomainfinder?key=%s&domain=%s&json",
			url.QueryEscape(key), url.QueryEscape(name))
		resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
			URL:    reqURL,
			Header: amasshttp.Header{"Accept": []string{"application/json"}},
		})
		cancel()
		e.Session.NetSem().Release()
		if err != nil || resp == nil || resp.Body == "" {
			continue
		}

		parsed, ok := parseC99Subdomains(name, resp.Body)
		if !ok {
			continue
		}

		for _, sub := range parsed {
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: sub}, 0); conf > 0 {
				subs.Insert(sub)
			}
		}
		break
	}

	return c.store(e, subs.Slice())
}

func parseC99Subdomains(baseDomain, body string) ([]string, bool) {
	if strings.TrimSpace(body) == "" {
		return nil, false
	}

	var result struct {
		Success    bool `json:"success"`
		Subdomains []struct {
			Subdomain string `json:"subdomain"`
		} `json:"subdomains"`
	}
	if err := json.Unmarshal([]byte(body), &result); err != nil || !result.Success {
		return nil, false
	}

	subs := stringset.New()
	defer subs.Close()

	base := strings.ToLower(strings.Trim(strings.TrimSpace(baseDomain), "."))
	for _, entry := range result.Subdomains {
		sub := strings.TrimSpace(amassdns.RemoveAsteriskLabel(entry.Subdomain))
		if sub == "" {
			continue
		}
		if base != "" && !strings.HasSuffix(strings.ToLower(sub), "."+base) && !strings.EqualFold(sub, base) {
			sub = sub + "." + base
		}
		sub = strings.ToLower(strings.Trim(sub, "."))
		if sub != "" {
			subs.Insert(sub)
		}
	}

	return subs.Slice(), true
}

func (c *c99) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, c.source, c.name, c.name+"-Handler")
}

func (c *c99) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, c.source)
}
