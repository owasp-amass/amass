// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package photon gives a precise position (support.PrecisePosition) the
// street address a Photon geocoding server of the user's own finds there,
// when no other geocoder has given it one. Photon reads OpenStreetMap's
// data, as Nominatim does, and is set up with options.photon_url; without
// it the plugin asks nothing, since Photon's public demonstration server is
// not for an application's use.
//
// An address is kept only when it has a house number, a street, a city and a
// country, and lies within support.ReverseRadius of the position
// (StreetAddress --geolocation--> GeoLocation).
package photon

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
	afmt "github.com/owasp-amass/amass/v5/internal/afmt"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

var agent = amasshttp.Header{"User-Agent": {"OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") +
	" (https://github.com/owasp-amass/amass)"}}

type plugin struct {
	name   string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewPhoton returns the Photon reverse geocoder.
func NewPhoton() et.Plugin {
	return &plugin{
		name:   "Photon",
		rlimit: rate.NewLimiter(rate.Every(100*time.Millisecond), 1),
		source: &et.Source{Name: "Photon", Confidence: 80},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	// after Nominatim's: asked only about a position it gave no address
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-GeoLocation",
		Position:     6,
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
	server := e.Session.Config().PhotonURL()
	if server == "" {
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

	body, err := p.query(ctx, e, server, g)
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

func (p *plugin) query(ctx context.Context, e *et.Event, server string, g *contact.GeoLocation) (string, error) {
	q := url.Values{}
	q.Set("lat", strconv.FormatFloat(g.Latitude, 'f', 6, 64))
	q.Set("lon", strconv.FormatFloat(g.Longitude, 'f', 6, 64))
	q.Set("limit", "1")

	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL:    server + "/reverse?" + q.Encode(),
		Header: agent,
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Body, nil
}

// answer is the part of Photon's reverse answer read: GeoJSON features, each
// a point (longitude, latitude) with its address.
type answer struct {
	Features []struct {
		Geometry struct {
			Coordinates []float64 `json:"coordinates"`
		} `json:"geometry"`
		Properties struct {
			HouseNumber string `json:"housenumber"`
			Street      string `json:"street"`
			City        string `json:"city"`
			Locality    string `json:"locality"`
			State       string `json:"state"`
			Postcode    string `json:"postcode"`
			CountryCode string `json:"countrycode"`
		} `json:"properties"`
	} `json:"features"`
}

// nearAddress returns the street address of Photon's first answer, when it
// has a house number, a street, a city and a country and lies within
// support.ReverseRadius of the position; otherwise nil.
func nearAddress(body string, g *contact.GeoLocation) *contact.StreetAddress {
	var a answer
	if err := json.Unmarshal([]byte(body), &a); err != nil || len(a.Features) == 0 {
		return nil
	}
	f := a.Features[0]
	if len(f.Geometry.Coordinates) < 2 ||
		support.Meters(g.Latitude, g.Longitude, f.Geometry.Coordinates[1], f.Geometry.Coordinates[0]) > support.ReverseRadius {
		return nil
	}
	pr := f.Properties
	city := strings.TrimSpace(pr.City)
	if city == "" {
		city = strings.TrimSpace(pr.Locality)
	}
	if strings.TrimSpace(pr.HouseNumber) == "" || strings.TrimSpace(pr.Street) == "" || city == "" ||
		len(strings.TrimSpace(pr.CountryCode)) != 2 {
		return nil
	}
	return support.NormalizeStreetAddress(&contact.StreetAddress{
		BuildingNumber: strings.TrimSpace(pr.HouseNumber),
		StreetName:     strings.TrimSpace(pr.Street),
		City:           city,
		Province:       strings.TrimSpace(pr.State),
		PostalCode:     strings.TrimSpace(pr.Postcode),
		Country:        strings.ToUpper(strings.TrimSpace(pr.CountryCode)),
	})
}
