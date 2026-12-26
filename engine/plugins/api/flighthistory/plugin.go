// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package flighthistory stores, for an aircraft registration, how often the
// aircraft landed at each airport in each closed calendar month, from
// FlightAware's AeroAPI with the user's own key. A company whose aircraft
// starts to land where another company has its headquarters is a lead to a
// possible merger, for a person to check.
//
// Only counts by month are kept: never a flight, a time or a route, and
// nothing about where an aircraft is now, so the current month is never asked
// for. An aircraft FlightAware does not show at its owner's request is left
// alone. The plugin adds nothing to the scope, creates no asset and dispatches
// no event.
//
// It is off by default twice over: it runs only when the configuration names
// its transformation (Identifier->FlightAware) and holds a key. FlightAware
// bills each request, so none is made twice where that can be helped: a month
// that is stored is not asked for again, a lookup that was put off half way
// goes on where it stopped, and one session at a time asks about an aircraft.
// A session makes a limited number of requests (semantics/flight_history.json).
package flighthistory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/time/rate"
)

// monthFormat is how a month is written in a graph.VisitMonth.
const monthFormat = "2006-01"

// historyRules are flight_history.json.
type historyRules struct {
	License             string `json:"_license"`
	About               string `json:"_about"`
	Specification       string `json:"specification"`
	PricePage           string `json:"price_page"`
	APIURL              string `json:"api_url"`
	MonthsBack          int    `json:"months_back"`
	WindowDays          int    `json:"window_days"`
	MarginDays          int    `json:"margin_days"`
	CursorMinutes       int    `json:"cursor_minutes"`
	MaxRequests         int    `json:"max_requests"`
	AirportsPage        string `json:"airports_page"`
	AirportsURL         string `json:"airports_url"`
	AirportsRefreshDays int    `json:"airports_refresh_days"`
	AirportsMaxBytes    int64  `json:"airports_max_bytes"`
}

var loadRules = sync.OnceValue(func() historyRules {
	var r historyRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("flight_history.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("flight_history.json: " + err.Error())
	}
	if !strings.HasPrefix(r.APIURL, "https://") || !strings.HasPrefix(r.AirportsURL, "https://") ||
		r.MonthsBack < 1 || r.WindowDays < 1 || r.MarginDays < 0 || r.CursorMinutes < 1 ||
		r.MaxRequests < 1 || r.AirportsRefreshDays < 1 || r.AirportsMaxBytes < 1 {
		panic("flight_history.json: api_url, airports_url and the limits are required")
	}
	return r
})

type plugin struct {
	name   string
	dir    string
	log    *slog.Logger
	rules  historyRules
	rlimit *rate.Limiter
	source *et.Source
	now    func() time.Time

	// downloading holds one value while a handler downloads the airports
	downloading chan struct{}

	mu      sync.Mutex
	budgets map[uuid.UUID]*budget
	turns   map[string]*turn // by registration
}

// NewFlightAware returns the FlightAware flight history collector.
func NewFlightAware() et.Plugin {
	return &plugin{
		name:  "FlightAware",
		dir:   filepath.Join(os.TempDir(), "amass-ourairports"),
		rules: loadRules(),
		// the Standard tier, the lowest with historical flights, allows five
		// result sets a second, and an aircraft's first six months take 31
		rlimit:  rate.NewLimiter(rate.Every(250*time.Millisecond), 1),
		source:  &et.Source{Name: "FlightAware", Confidence: 90},
		now:     time.Now,
		budgets: map[uuid.UUID]*budget{},
		turns:   map[string]*turn{},

		downloading: make(chan struct{}, 1),
	}
}

func (p *plugin) Name() string { return p.name }

// CredentialFields names the credentials the data source needs.
func (p *plugin) CredentialFields() []string { return []string{"apikey"} }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-Handler",
		Position:     50,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Identifier)},
		EventType:    oam.Identifier,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

// check stores the closed months of an aircraft's landings that are not
// stored yet, and marks the registration as asked once all of them are, or
// once FlightAware said that it has none to show.
func (p *plugin) check(e *et.Event) error {
	id, ok := e.Entity.Asset.(*oamgen.Identifier)
	if !ok {
		return errors.New("failed to extract the Identifier asset")
	}
	registration := strings.ToUpper(strings.TrimSpace(id.ID))
	if id.Type != graph.AircraftIdentifier || registration == "" {
		return nil
	}

	if !e.Session.Config().NamesTransformation(string(oam.Identifier), p.name) {
		return nil
	}
	key := p.key(e)
	if key == "" {
		return nil
	}

	// what is stored is read once the turn has come, since the lookup before
	// this one may have stored it; it may have had another database, too
	end, ok := p.turn(e.Session.Ctx(), registration)
	if !ok {
		return nil
	}
	defer end()

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Identifier), string(oam.Identifier), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	logged := slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler")
	stored, err := p.storedMonths(e)
	if err != nil {
		// asking without knowing what is stored could pay for it twice
		e.Session.Log().Info("the stored months of an aircraft's landings could not be read, so FlightAware was not asked",
			"registration", registration, "error", err.Error(), logged)
		return nil
	}

	l := &lookup{p: p, e: e, registration: registration, key: key, budget: p.budget(e.Session), logged: logged,
		airportsFile: sync.OnceValue(func() string { return p.airportsFile(e, logged) })}
	if l.fetch(p.missing(stored)) {
		support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	}
	return nil
}

// key returns the first API key the configuration has, or "".
func (p *plugin) key(e *et.Event) string {
	ds := e.Session.Config().GetDataSourceConfig(p.name)
	if ds == nil {
		return ""
	}
	for _, cr := range ds.Creds {
		if cr != nil && cr.Apikey != "" {
			return cr.Apikey
		}
	}
	return ""
}

// storedMonths returns the months of landings the registration already has,
// from any source. Every property is read, not only the months: a repository
// answers a name it finds nothing under with an error, as it does a read that
// failed, and an asset a collector stored always has its source at least, so
// an error here is a failed read.
func (p *plugin) storedMonths(e *et.Event) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 20*time.Second)
	defer cancel()

	tags, err := e.Session.DB().FindEntityTags(ctx, e.Entity, time.Time{})
	if err != nil {
		return nil, err
	}
	months := map[string]bool{}
	for _, tag := range tags {
		sp, ok := tag.Property.(*oamgen.SimpleProperty)
		if !ok || sp.PropertyName != graph.VisitsProperty {
			continue
		}
		var m graph.VisitMonth
		if json.Unmarshal([]byte(sp.PropertyValue), &m) == nil && m.Month != "" {
			months[m.Month] = true
		}
	}
	return months, nil
}

// currentMonth returns the start of the month that is not over yet.
func (p *plugin) currentMonth() time.Time {
	now := p.now().UTC()
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// missing returns the start of each closed month that is to be asked for, the
// latest first, so that the session's limit leaves out the oldest.
func (p *plugin) missing(stored map[string]bool) []time.Time {
	var out []time.Time
	current := p.currentMonth()
	for back := 1; back <= p.rules.MonthsBack; back++ {
		if m := current.AddDate(0, -back, 0); !stored[m.Format(monthFormat)] {
			out = append(out, m)
		}
	}
	return out
}
