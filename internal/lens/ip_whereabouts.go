// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// IPWhereabouts is where the sources place an IP address: the positions
// stored for it (IPAddress --geolocation--> GeoLocation) and the countries
// the sources state (graph.GeoCountryProperty), each with the sources that
// gave it. It is read from what is stored, never looked up.
type IPWhereabouts struct {
	Positions []IPPosition    `json:"positions,omitempty"`
	Countries []StatedCountry `json:"countries,omitempty"`
	// Disagree is set when the sources name more than one country.
	Disagree bool `json:"disagree,omitempty"`
	// Summary says where the sources place the address in a sentence, and
	// where they disagree.
	Summary string `json:"summary,omitempty"`
}

// IPPosition is one position a source places an address at, in meters of
// uncertainty.
type IPPosition struct {
	ID          string   `json:"id"`
	Latitude    float64  `json:"latitude"`
	Longitude   float64  `json:"longitude"`
	Uncertainty float64  `json:"uncertainty,omitempty"`
	Sources     []string `json:"sources,omitempty"`
}

// StatedCountry is a country the sources say an address is in, with the
// sources that say it; Geofeed is the network owner's feed when that is
// one of them.
type StatedCountry struct {
	Country string   `json:"country"`
	Sources []string `json:"sources"`
	Geofeed string   `json:"geofeed,omitempty"`
}

// geofeedSource is the source name of a network owner's geofeed.
const geofeedSource = "Geofeed"

// ipEvidence bounds the properties read of an address.
const ipEvidence = 200

// IPWhereaboutsOf reads where the sources place an IP address, or nil for
// another asset or an address nothing places.
func IPWhereaboutsOf(ctx context.Context, g graph.Graph, a graph.Asset) *IPWhereabouts {
	if g == nil || a.Type != "IPAddress" {
		return nil
	}
	w := &IPWhereabouts{}

	er, _ := g.(graph.EdgeEvidenceReader)
	if edges, err := g.Edges(ctx, a.ID, "out", "geolocation", time.Time{}); err == nil {
		for _, e := range edges {
			pos, err := g.GetAsset(ctx, e.ToID)
			if err != nil || pos.Type != "GeoLocation" {
				continue
			}
			w.Positions = append(w.Positions, IPPosition{ID: pos.ID, Latitude: contentFloat(pos, "latitude"),
				Longitude: contentFloat(pos, "longitude"), Uncertainty: contentFloat(pos, "uncertainty"),
				Sources: edgeSources(ctx, er, e.ID)})
		}
	}

	byCountry := map[string]*StatedCountry{}
	var feed string
	if ev, err := g.Evidence(ctx, a.ID, ipEvidence); err == nil {
		for _, e := range ev {
			name, value, source := simpleProperty(e)
			switch name {
			case graph.GeofeedProperty:
				feed = value
			case graph.GeoCountryProperty:
				value = strings.ToUpper(value)
				if value == "" || source == "" {
					continue
				}
				c := byCountry[value]
				if c == nil {
					c = &StatedCountry{Country: value}
					byCountry[value] = c
				}
				if !slices.Contains(c.Sources, source) {
					c.Sources = append(c.Sources, source)
				}
			}
		}
	}
	for _, c := range byCountry {
		sort.Strings(c.Sources)
		if slices.Contains(c.Sources, geofeedSource) {
			c.Geofeed = feed
		}
		w.Countries = append(w.Countries, *c)
	}
	// the most sources first, then by country
	sort.Slice(w.Countries, func(i, j int) bool {
		x, y := w.Countries[i], w.Countries[j]
		if len(x.Sources) != len(y.Sources) {
			return len(x.Sources) > len(y.Sources)
		}
		return x.Country < y.Country
	})

	if len(w.Positions) == 0 && len(w.Countries) == 0 {
		return nil
	}
	w.Disagree = len(w.Countries) > 1
	w.Summary = whereaboutsSummary(w)
	return w
}

// simpleProperty reads a simple property's name and value from evidence,
// and the source that stated it.
func simpleProperty(e graph.Evidence) (string, string, string) {
	data, err := json.Marshal(e.Property)
	if err != nil {
		return "", "", ""
	}
	var p struct {
		Name   string `json:"property_name"`
		Value  string `json:"property_value"`
		Source string `json:"source"`
	}
	if json.Unmarshal(data, &p) != nil {
		return "", "", ""
	}
	if p.Source == "" {
		p.Source = e.Collector
	}
	return p.Name, strings.TrimSpace(p.Value), p.Source
}

// whereaboutsSummary says where the sources place the address: "DB-IP and
// RIPE-IPmap say US." or, when they disagree, "The sources disagree: DB-IP
// says US; the network's own geofeed says DE."
func whereaboutsSummary(w *IPWhereabouts) string {
	if len(w.Countries) == 0 {
		return ""
	}
	var parts []string
	for _, c := range w.Countries {
		parts = append(parts, sourcesPhrase(c.Sources)+" "+sayOrSays(c.Sources)+" "+c.Country)
	}
	if !w.Disagree {
		return upperFirst(parts[0]) + "."
	}
	return "The sources disagree: " + strings.Join(parts, "; ") + "."
}

// sourcesPhrase names the sources, the geofeed as the network's own.
func sourcesPhrase(sources []string) string {
	var names []string
	for _, s := range sources {
		if s == geofeedSource {
			s = "the network's own geofeed"
		}
		names = append(names, s)
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func sayOrSays(sources []string) string {
	if len(sources) == 1 {
		return "says"
	}
	return "say"
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
