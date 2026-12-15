// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package census geocodes street addresses in the United States, Puerto Rico
// and the US island areas with the US Census Bureau's geocoder, a free,
// keyless government service that matches an address against the Bureau's
// address ranges. Each address is asked about once: its position is stored
// as a GeoLocation (StreetAddress --geolocation--> GeoLocation), which the
// collectors that look for what stands at an address read. An address the
// geocoder matches more than once, or at another house number, is left
// without a position rather than given a doubtful one.
package census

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
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

// benchmark is the address range release the geocoder matches against: the
// current one.
const benchmark = "Public_AR_Current"

type plugin struct {
	name   string
	api    string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewCensus returns the US Census Bureau geocoder.
func NewCensus() et.Plugin {
	return &plugin{
		name: "Census-Geocoder",
		api:  "https://geocoding.geo.census.gov/geocoder/locations/onelineaddress",
		// a government service with no posted limit: asked gently all the same
		rlimit: rate.NewLimiter(rate.Every(500*time.Millisecond), 1),
		source: &et.Source{Name: "Census-Geocoder", Confidence: 90},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     5,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.GeoLocation)},
		EventType:    oam.StreetAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

func (p *plugin) check(e *et.Event) error {
	loc, ok := e.Entity.Asset.(*contact.StreetAddress)
	if !ok {
		return errors.New("failed to extract the StreetAddress asset")
	}
	line := oneLine(loc)
	if !support.USGeocoded(loc) || line == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	if support.GeoLocated(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	body, err := p.query(ctx, e, line)
	if err != nil {
		// not marked as asked: the address is asked about again later
		e.Session.Log().Info("geocoder request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if lat, lon, ok := match(body, loc); ok {
		if support.StoreGeoLocation(ctx, e.Session, e.Entity, lat, lon, 0, p.source) != nil {
			e.Session.Log().Info("street address geocoded", "address", loc.Address,
				slog.Group("plugin", "name", p.name))
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// oneLine is the address as the geocoder reads it: number and street, city,
// state and ZIP code, or "" without a street.
func oneLine(loc *contact.StreetAddress) string {
	street := strings.TrimSpace(strings.Join(strings.Fields(loc.BuildingNumber+" "+loc.StreetName), " "))
	if loc.StreetName == "" || street == "" {
		return ""
	}

	parts := []string{street}
	for _, s := range []string{loc.City, strings.TrimSpace(loc.Province + " " + loc.PostalCode)} {
		if s = strings.TrimSpace(s); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func (p *plugin) query(ctx context.Context, e *et.Event, line string) (string, error) {
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: p.api + "?address=" + url.QueryEscape(line) + "&benchmark=" + benchmark + "&format=json",
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Body, nil
}

// answer is the part of the geocoder's answer read: each address it matched
// and where.
type answer struct {
	Result struct {
		AddressMatches []struct {
			MatchedAddress string `json:"matchedAddress"`
			Coordinates    struct {
				X float64 `json:"x"`
				Y float64 `json:"y"`
			} `json:"coordinates"`
		} `json:"addressMatches"`
	} `json:"result"`
}

// match returns the position of the one address the geocoder matched, when
// it matched exactly one and, for an address with a house number, at that
// number.
func match(body string, loc *contact.StreetAddress) (float64, float64, bool) {
	var a answer
	if err := json.Unmarshal([]byte(body), &a); err != nil || len(a.Result.AddressMatches) != 1 {
		return 0, 0, false
	}

	m := a.Result.AddressMatches[0]
	if n := strings.TrimSpace(loc.BuildingNumber); n != "" {
		first, _, _ := strings.Cut(strings.TrimSpace(m.MatchedAddress), " ")
		if !support.SameBuildingNumber(first, n) {
			return 0, 0, false
		}
	}
	return m.Coordinates.Y, m.Coordinates.X, true
}
