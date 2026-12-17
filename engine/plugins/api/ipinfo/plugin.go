// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ipinfo asks IPinfo Lite, IPinfo's free API, which country an IP
// address is in, and keeps the answer as a property of the address
// (graph.GeoCountryProperty). It is a check only: IPinfo Lite names a
// country, not a place, so no position is made from it, and the explorer
// and the tools show where the other sources' countries disagree with it.
//
// IPinfo Lite needs a free token (the apikey credential); without one the
// plugin asks nothing. The token is sent in a header, never in the URL.
package ipinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// server is IPinfo Lite's API.
const server = "https://api.ipinfo.io/lite/"

type plugin struct {
	name   string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewIPinfo returns the IPinfo Lite plugin.
func NewIPinfo() et.Plugin {
	return &plugin{
		name:   "IPinfo",
		rlimit: rate.NewLimiter(rate.Every(200*time.Millisecond), 1),
		source: &et.Source{Name: "IPinfo", Confidence: 60},
	}
}

func (p *plugin) Name() string { return p.name }

// CredentialFields names the credentials the data source needs.
func (p *plugin) CredentialFields() []string { return []string{"apikey"} }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-IPAddress",
		Position:     32,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.GeoLocation)},
		EventType:    oam.IPAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

func (p *plugin) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	addr := ip.Address.String()
	if reserved, _ := amassnet.IsReservedAddress(addr); reserved {
		return nil
	}
	token, err := support.GetAPI(p.name, e)
	if err != nil || token == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	code, err := p.query(ctx, e, addr, token)
	if err != nil {
		// not marked as asked: the address is asked about again later
		e.Session.Log().Info("IPinfo request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	support.StoreStatedCountry(ctx, e.Session, e.Entity, code, p.source)
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// query returns the country IPinfo Lite names for the address, "" for none.
func (p *plugin) query(ctx context.Context, e *et.Event, addr, token string) (string, error) {
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL:    server + url.PathEscape(addr),
		Header: amasshttp.Header{"Authorization": {"Bearer " + token}, "Accept": {"application/json"}},
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	var a struct {
		CountryCode string `json:"country_code"`
		Bogon       bool   `json:"bogon"`
	}
	if err := json.Unmarshal([]byte(resp.Body), &a); err != nil {
		return "", err
	}
	if a.Bogon {
		return "", nil
	}
	return a.CountryCode, nil
}
