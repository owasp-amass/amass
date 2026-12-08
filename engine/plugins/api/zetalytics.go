// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

type zetalytics struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

func NewZetalytics() et.Plugin {
	limit := rate.Every(5 * time.Second)

	return &zetalytics{
		name:   "ZETAlytics",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "ZETAlytics",
			Confidence: 100,
		},
	}
}

func (z *zetalytics) Name() string {
	return z.name
}

// CredentialFields names the credentials the data source needs.
func (z *zetalytics) CredentialFields() []string { return []string{"apikey"} }

func (z *zetalytics) Start(r et.Registry) error {
	z.log = r.Log().WithGroup("plugin").With("name", z.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       z,
		Name:         z.name + "-Handler",
		Position:     32,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     z.check,
	}); err != nil {
		return err
	}

	z.log.Info("Plugin started")
	return nil
}

func (z *zetalytics) Stop() {
	z.log.Info("Plugin stopped")
}

func (z *zetalytics) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	ds := e.Session.Config().GetDataSourceConfig(z.name)
	if ds == nil || len(ds.Creds) == 0 {
		return nil
	}

	var keys []string
	for _, cr := range ds.Creds {
		if cr != nil && cr.Apikey != "" {
			keys = append(keys, cr.Apikey)
		}
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), z.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, z.source, since) {
		names = append(names, z.query(e, fqdn.Name, keys)...)
		support.MarkAssetMonitored(e.Session, e.Entity, z.source)
	}

	if len(names) > 0 {
		z.process(e, names)
	}
	return nil
}

func (z *zetalytics) query(e *et.Event, name string, keys []string) []*dbt.Entity {
	names := support.NewFQDNFilter()
	defer names.Close()

	for _, key := range keys {
		start := time.Now().Add((time.Hour * 24) * -90).Unix() // The epoch 90 days ago
		url := "https://zonecruncher.com/api/v1/subdomains?q=" + neturl.QueryEscape(name) +
			"&token=" + neturl.QueryEscape(key) + "&tsfield=last_seen&start=" + strconv.FormatInt(start, 10)

		_ = support.WaitLimit(e.Session.Ctx(), z.rlimit)
		e.Session.NetSem().Acquire()

		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
		defer cancel()

		resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: url})
		e.Session.NetSem().Release()
		if err != nil || resp.Body == "" {
			continue
		}

		var result struct {
			Total      int `json:"total"`
			Subdomains []struct {
				FQDN string `json:"qname"`
				//FirstSeen string `json:"first_seen"`
				//LastSeen  string `json:"last_seen"`
			} `json:"results"`
			Msg string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(resp.Body), &result); err != nil || result.Total == 0 {
			break
		}

		for _, s := range result.Subdomains {
			name := strings.ToLower(strings.TrimSpace(amassdns.RemoveAsteriskLabel(amasshttp.CleanName(s.FQDN))))
			// if the subdomain is not in scope, skip it
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: name}, 0); conf > 0 {
				names.Insert(name)
			}
		}
		break
	}

	names.Prune(1000)
	return z.store(e, names.Slice())
}

func (z *zetalytics) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, z.source, z.name, z.name+"-Handler")
}

func (z *zetalytics) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, z.source)
}
