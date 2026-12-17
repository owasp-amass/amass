// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package opencage gives a precise position (support.PrecisePosition) the
// street address OpenCage's geocoding API finds there, when neither
// Nominatim nor a Photon server has given it one. OpenCage needs a key (the
// apikey credential); without one the plugin asks nothing.
//
// OpenCage takes its key only in the URL, so the key is never written to a
// log: a failed request is logged without its URL. Each request asks
// OpenCage not to record it (no_record).
//
// An address is kept only when it has a house number, a street, a city and a
// country, and lies within support.ReverseRadius of the position
// (StreetAddress --geolocation--> GeoLocation).
package opencage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

// server is OpenCage's geocoding API.
const server = "https://api.opencagedata.com/geocode/v1/json"

type plugin struct {
	name   string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewOpenCage returns the OpenCage reverse geocoder.
func NewOpenCage() et.Plugin {
	return &plugin{
		name:   "OpenCage",
		rlimit: rate.NewLimiter(rate.Every(time.Second), 1),
		source: &et.Source{Name: "OpenCage", Confidence: 80},
	}
}

func (p *plugin) Name() string { return p.name }

// CredentialFields names the credentials the data source needs.
func (p *plugin) CredentialFields() []string { return []string{"apikey"} }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	// after Nominatim's and Photon's: asked only about a position they gave
	// no address
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-GeoLocation",
		Position:     7,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.StreetAddress)},
		EventType:    oam.GeoLocation,
		Callback:     p.reverse,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

func (p *plugin) reverse(e *et.Event) error {
	g, ok := e.Entity.Asset.(*contact.GeoLocation)
	if !ok {
		return errors.New("failed to extract the GeoLocation asset")
	}
	key, err := support.GetAPI(p.name, e)
	if err != nil || key == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.GeoLocation), string(oam.StreetAddress), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	if !support.PrecisePosition(ctx, e.Session, e.Entity) || support.Addressed(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	body, err := p.query(ctx, e, g, key)
	if err != nil {
		// not marked as asked: the position is asked about again later
		e.Session.Log().Info("reverse geocoder request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if loc := nearAddress(body, g); loc != nil {
		if addr := support.StoreAddressAt(ctx, e.Session, e.Entity, loc, p.source); addr != nil {
			e.Session.Log().Info("position given its street address", "address", loc.Address,
				slog.Group("plugin", "name", p.name))
			if e.Dispatcher != nil {
				_ = e.Dispatcher.DispatchEvent(&et.Event{Name: loc.Address, Entity: addr, Session: e.Session})
			}
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// errRequest is the failure logged for a request that did not get through:
// the client's own error names the URL, which holds the key.
var errRequest = errors.New("the request did not get through")

func (p *plugin) query(ctx context.Context, e *et.Event, g *contact.GeoLocation, key string) (string, error) {
	q := url.Values{}
	q.Set("q", strconv.FormatFloat(g.Latitude, 'f', 6, 64)+","+strconv.FormatFloat(g.Longitude, 'f', 6, 64))
	q.Set("key", key)
	q.Set("no_annotations", "1")
	q.Set("no_record", "1")
	q.Set("limit", "1")

	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: server + "?" + q.Encode(),
	})
	if err != nil {
		return "", errRequest
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// answer is the part of OpenCage's answer read.
type answer struct {
	Results []struct {
		Geometry struct {
			Lat float64 `json:"lat"`
			Lng float64 `json:"lng"`
		} `json:"geometry"`
		Components struct {
			HouseNumber  string `json:"house_number"`
			Road         string `json:"road"`
			City         string `json:"city"`
			Town         string `json:"town"`
			Village      string `json:"village"`
			Hamlet       string `json:"hamlet"`
			Municipality string `json:"municipality"`
			State        string `json:"state"`
			Postcode     string `json:"postcode"`
			CountryCode  string `json:"country_code"`
		} `json:"components"`
	} `json:"results"`
}

// nearAddress returns the street address of OpenCage's first answer, when it
// has a house number, a street, a city and a country and lies within
// support.ReverseRadius of the position; otherwise nil.
func nearAddress(body string, g *contact.GeoLocation) *contact.StreetAddress {
	var a answer
	if err := json.Unmarshal([]byte(body), &a); err != nil || len(a.Results) == 0 {
		return nil
	}
	r := a.Results[0]
	if support.Meters(g.Latitude, g.Longitude, r.Geometry.Lat, r.Geometry.Lng) > support.ReverseRadius {
		return nil
	}
	c := r.Components
	city := ""
	for _, v := range []string{c.City, c.Town, c.Village, c.Hamlet, c.Municipality} {
		if v = strings.TrimSpace(v); v != "" {
			city = v
			break
		}
	}
	road := strings.TrimSpace(c.Road)
	if strings.TrimSpace(c.HouseNumber) == "" || road == "" || strings.EqualFold(road, "unnamed road") ||
		city == "" || len(strings.TrimSpace(c.CountryCode)) != 2 {
		return nil
	}
	return support.NormalizeStreetAddress(&contact.StreetAddress{
		BuildingNumber: strings.TrimSpace(c.HouseNumber),
		StreetName:     road,
		City:           city,
		Province:       strings.TrimSpace(c.State),
		PostalCode:     strings.TrimSpace(c.Postcode),
		Country:        strings.ToUpper(strings.TrimSpace(c.CountryCode)),
	})
}
