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

type urlScan struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewURLScan returns the URLScan API data source plugin.
func NewURLScan() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &urlScan{
		name:   "URLScan",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "URLScan",
			Confidence: 80,
		},
	}
}

func (u *urlScan) Name() string {
	return u.name
}

func (u *urlScan) Start(r et.Registry) error {
	u.log = r.Log().WithGroup("plugin").With("name", u.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       u,
		Name:         u.name + "-Handler",
		Position:     33,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     u.check,
	}); err != nil {
		return err
	}

	u.log.Info("Plugin started")
	return nil
}

func (u *urlScan) Stop() {
	if u.log != nil {
		u.log.Info("Plugin stopped")
	}
}

func (u *urlScan) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	var keys []string
	if ds := e.Session.Config().GetDataSourceConfig(u.name); ds != nil {
		for _, cr := range ds.Creds {
			if cr != nil && cr.Apikey != "" {
				keys = append(keys, cr.Apikey)
			}
		}
	}
	if len(keys) == 0 {
		// URLScan allows unauthenticated search requests for public scan data.
		keys = append(keys, "")
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), u.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, u.source, since) {
		names = append(names, u.query(e, fqdn.Name, keys)...)
		support.MarkAssetMonitored(e.Session, e.Entity, u.source)
	}

	if len(names) > 0 {
		u.process(e, names)
	}
	return nil
}

type urlScanSearchResponse struct {
	HasMore bool `json:"has_more"`
	Results []struct {
		Task struct {
			Domain string `json:"domain"`
		} `json:"task"`
		Page struct {
			Domain string `json:"domain"`
		} `json:"page"`
		Lists struct {
			Domains []string `json:"domains"`
		} `json:"lists"`
		Sort []json.RawMessage `json:"sort"`
	} `json:"results"`
}

func (u *urlScan) query(e *et.Event, name string, keys []string) []*dbt.Entity {
	const maxPages = 10
	subs := stringset.New()
	defer subs.Close()

	for _, key := range keys {
		searchAfter := ""
		success := false

		for page := 0; page < maxPages; page++ {
			if err := u.rlimit.Wait(e.Session.Ctx()); err != nil {
				break
			}
			e.Session.NetSem().Acquire()

			reqURL := "https://urlscan.io/api/v1/search/?size=100&q=" + url.QueryEscape("domain:"+name)
			if searchAfter != "" {
				reqURL += "&search_after=" + url.QueryEscape(searchAfter)
			}

			header := amasshttp.Header{"Accept": []string{"application/json"}}
			if key != "" {
				header["API-Key"] = []string{key}
			}

			ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
			resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
				URL:    reqURL,
				Header: header,
			})
			cancel()
			e.Session.NetSem().Release()
			if err != nil || resp == nil || resp.Body == "" {
				break
			}

			parsed, nextCursor, hasMore, ok := parseURLScanResponse(resp.Body)
			if !ok {
				break
			}
			success = true

			for _, d := range parsed {
				if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: d}, 0); conf > 0 {
					subs.Insert(d)
				}
			}

			if !hasMore || nextCursor == "" {
				break
			}
			searchAfter = nextCursor
		}

		if success {
			break
		}
	}

	return u.store(e, subs.Slice())
}

func parseURLScanResponse(body string) (domains []string, nextCursor string, hasMore bool, ok bool) {
	if strings.TrimSpace(body) == "" {
		return nil, "", false, false
	}

	var result urlScanSearchResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, "", false, false
	}

	subs := stringset.New()
	defer subs.Close()

	addDomain := func(raw string) {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(amassdns.RemoveAsteriskLabel(raw)), "."))
		if d != "" {
			subs.Insert(d)
		}
	}

	for _, r := range result.Results {
		addDomain(r.Task.Domain)
		addDomain(r.Page.Domain)
		for _, d := range r.Lists.Domains {
			addDomain(d)
		}
	}

	if len(result.Results) > 0 {
		last := result.Results[len(result.Results)-1]
		nextCursor = formatURLScanSort(last.Sort)
	}

	return subs.Slice(), nextCursor, result.HasMore, true
}

func formatURLScanSort(sort []json.RawMessage) string {
	if len(sort) == 0 {
		return ""
	}

	parts := make([]string, 0, len(sort))
	for _, raw := range sort {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			parts = append(parts, s)
			continue
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed != "" && trimmed != "null" {
			parts = append(parts, fmt.Sprint(trimmed))
		}
	}
	return strings.Join(parts, ",")
}

func (u *urlScan) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, u.source, u.name, u.name+"-Handler")
}

func (u *urlScan) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, u.source)
}
