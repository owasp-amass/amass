// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

type fofa struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewFOFA returns the FOFA cyberspace search API data source plugin.
func NewFOFA() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &fofa{
		name:   "FOFA",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "FOFA",
			Confidence: 80,
		},
	}
}

func (f *fofa) Name() string {
	return f.name
}

func (f *fofa) Start(r et.Registry) error {
	f.log = r.Log().WithGroup("plugin").With("name", f.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       f,
		Name:         f.name + "-Handler",
		Position:     42,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     f.check,
	}); err != nil {
		return err
	}

	f.log.Info("Plugin started")
	return nil
}

func (f *fofa) Stop() {
	if f.log != nil {
		f.log.Info("Plugin stopped")
	}
}

func (f *fofa) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	ds := e.Session.Config().GetDataSourceConfig(f.name)
	if ds == nil || len(ds.Creds) == 0 {
		return nil
	}

	var creds []*config.Credentials
	for _, cr := range ds.Creds {
		if cr != nil && cr.Apikey != "" {
			creds = append(creds, cr)
		}
	}
	if len(creds) == 0 {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), f.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, f.source, since) {
		names = append(names, f.query(e, fqdn.Name, creds)...)
		support.MarkAssetMonitored(e.Session, e.Entity, f.source)
	}

	if len(names) > 0 {
		f.process(e, names)
	}
	return nil
}

func (f *fofa) query(e *et.Event, name string, creds []*config.Credentials) []*dbt.Entity {
	const (
		pageSize = 100
		maxPages = 10
	)

	subs := stringset.New()
	defer subs.Close()

	qbase64 := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`domain="%s"`, name)))
	for _, cr := range creds {
		success := false

		for page := 1; page <= maxPages; page++ {
			if err := f.rlimit.Wait(e.Session.Ctx()); err != nil {
				break
			}
			e.Session.NetSem().Acquire()

			reqURL := f.buildURL(cr.Username, cr.Apikey, qbase64, page, pageSize)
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

			parsed, count, total, ok := parseFOFAResponse(resp.Body)
			if !ok {
				break
			}
			success = true

			for _, d := range parsed {
				if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: d}, 0); conf > 0 {
					subs.Insert(d)
				}
			}

			if count < pageSize || (total > 0 && page*pageSize >= total) {
				break
			}
		}

		if success {
			break
		}
	}

	return f.store(e, subs.Slice())
}

func (f *fofa) buildURL(email, key, qbase64 string, page, size int) string {
	params := url.Values{}
	if email != "" {
		params.Set("email", email)
	}
	params.Set("key", key)
	params.Set("qbase64", qbase64)
	params.Set("fields", "host")
	params.Set("page", fmt.Sprintf("%d", page))
	params.Set("size", fmt.Sprintf("%d", size))
	return "https://fofa.info/api/v1/search/all?" + params.Encode()
}

func parseFOFAResponse(body string) (domains []string, rowCount int, total int, ok bool) {
	if strings.TrimSpace(body) == "" {
		return nil, 0, 0, false
	}

	var raw struct {
		Error   bool              `json:"error"`
		Size    int               `json:"size"`
		Total   int               `json:"total"`
		Results []json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil || raw.Error {
		return nil, 0, 0, false
	}

	subs := stringset.New()
	defer subs.Close()

	for _, item := range raw.Results {
		var single string
		if err := json.Unmarshal(item, &single); err == nil {
			if host := extractFOFAHost(single); host != "" {
				subs.Insert(host)
			}
			continue
		}

		var row []json.RawMessage
		if err := json.Unmarshal(item, &row); err == nil && len(row) > 0 {
			var cell string
			if err := json.Unmarshal(row[0], &cell); err == nil {
				if host := extractFOFAHost(cell); host != "" {
					subs.Insert(host)
				}
			}
		}
	}

	totalCount := raw.Total
	if totalCount == 0 {
		totalCount = raw.Size
	}

	return subs.Slice(), len(raw.Results), totalCount, true
}

func extractFOFAHost(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" {
		return ""
	}

	if strings.Contains(val, "://") {
		if u, err := url.Parse(val); err == nil && u.Hostname() != "" {
			val = u.Hostname()
		}
	} else {
		if idx := strings.Index(val, "/"); idx != -1 {
			val = val[:idx]
		}
		if host, _, err := net.SplitHostPort(val); err == nil && host != "" {
			val = host
		}
	}

	val = amassdns.RemoveAsteriskLabel(val)
	val = strings.ToLower(strings.Trim(val, "."))
	if net.ParseIP(val) != nil {
		return ""
	}
	return val
}

func (f *fofa) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, f.source, f.name, f.name+"-Handler")
}

func (f *fofa) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, f.source)
}
