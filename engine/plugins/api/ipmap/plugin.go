// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ipmap places IP addresses with RIPE IPmap, the RIPE NCC's free
// geolocation service for Internet infrastructure, keeping the city it names
// as a GeoLocation (IPAddress --geolocation--> GeoLocation) with a city-wide
// uncertainty, and the country it names as a property of the address
// (graph.GeoCountryProperty).
//
// IPmap answers from several engines. Most read what is already known: places
// people have reported (crowdsourced), exchange points (ixp), the delays RIPE
// Atlas probes already measured (latency) and names in reverse DNS
// (reverse-dns); these are always asked. Two engines measure: single-radius
// and simple-anycast have RIPE Atlas probes ping the address. They are asked
// only on an active run, and only about an address the run's scope names
// itself, as a probe of the run's own would be.
//
// The service is shared, so the engine asks it at most one question a second
// whatever the number of enumerations, and about each address once within
// its time to live.
package ipmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// server is IPmap's API.
const server = "https://ipmap-api.ripe.net/v1/locate/"

// The engines asked: those that read what is known, and those that measure.
const (
	passiveEngines = "crowdsourced,ixp,latency,reverse-dns"
	activeEngines  = passiveEngines + ",single-radius,simple-anycast"
)

type plugin struct {
	name   string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewIPmap returns the RIPE IPmap geolocation plugin.
func NewIPmap() et.Plugin {
	return &plugin{
		name:   "RIPE-IPmap",
		rlimit: rate.NewLimiter(rate.Every(time.Second), 1),
		source: &et.Source{Name: "RIPE-IPmap", Confidence: 60},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-IPAddress",
		Position:     31,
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

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	body, err := p.query(ctx, e, addr, engines(e, ip))
	if err != nil {
		// not marked as asked: the address is asked about again later
		e.Session.Log().Info("IPmap request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if code := countryOf(body); code != "" {
		support.StoreStatedCountry(ctx, e.Session, e.Entity, code, p.source)
	}
	if lat, lon, ok := cityOf(body); ok &&
		support.StoreGeoLocation(ctx, e.Session, e.Entity, lat, lon, support.CityUncertainty, p.source) != nil {
		e.Session.Log().Info("IP address placed in its city", "address", addr, slog.Group("plugin", "name", p.name))
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// engines are the engines asked about an address: the measuring ones too on
// an active run, for an address the scope names itself.
func engines(e *et.Event, ip *oamnet.IPAddress) string {
	if !e.Session.Config().Active {
		return passiveEngines
	}
	if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf <= 0 {
		return passiveEngines
	}
	return activeEngines
}

func (p *plugin) query(ctx context.Context, e *et.Event, addr, engines string) (string, error) {
	q := url.Values{}
	q.Set("engines", engines)
	q.Set("client", "owasp-amass")

	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: server + url.PathEscape(addr) + "/best?" + q.Encode(),
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Body, nil
}

// answer is the part of IPmap's best answer read.
type answer struct {
	Location *struct {
		Type      string   `json:"type"`
		CityName  string   `json:"cityName"`
		Country   string   `json:"countryCodeAlpha2"`
		Latitude  *float64 `json:"latitude"`
		Longitude *float64 `json:"longitude"`
	} `json:"location"`
}

// cityOf returns where IPmap's best answer places the address's city, when
// it names one.
func cityOf(body string) (float64, float64, bool) {
	var a answer
	if err := json.Unmarshal([]byte(body), &a); err != nil || a.Location == nil {
		return 0, 0, false
	}
	l := a.Location
	if !strings.EqualFold(l.Type, "city") || strings.TrimSpace(l.CityName) == "" ||
		l.Latitude == nil || l.Longitude == nil {
		return 0, 0, false
	}
	return *l.Latitude, *l.Longitude, true
}

// countryOf returns the country IPmap's best answer names, or "".
func countryOf(body string) string {
	var a answer
	if err := json.Unmarshal([]byte(body), &a); err != nil || a.Location == nil {
		return ""
	}
	return a.Location.Country
}
