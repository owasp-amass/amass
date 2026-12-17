// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import "testing"

// An IP address's details say where the sources place it, link the network
// owner's geofeed, and mark sources that name different countries.
func TestIPDetailsSayWhereItIs(t *testing.T) {
	w := newWorld()
	w.whereabouts["ip1"] = obj{
		"disagree": true,
		"summary":  "The sources disagree: DB-IP and RIPE-IPmap say US; the network's own geofeed says DE.",
		"countries": []any{
			obj{"country": "US", "sources": []any{"DB-IP", "RIPE-IPmap"}},
			obj{"country": "DE", "sources": []any{"Geofeed"}, "geofeed": "https://noc.acme.example/geofeed.csv"},
		},
		"positions": []any{obj{"id": "geo1", "latitude": 42.1, "longitude": -75.2, "uncertainty": 25000,
			"sources": []any{"DB-IP", "RIPE-IPmap"}}},
	}
	p := open(t, w, "focus=ip1")

	box := p.details().loc(".whereabouts").first()
	box.expectContains("Where it is")
	box.expectContains("The sources disagree: DB-IP and RIPE-IPmap say US; the network's own geofeed says DE.")
	box.expectContains("42.1000, -75.2000 ±25 km")
	p.details().loc(".whereabouts.disagree").expectCount(1)
	box.loc(".country").expectCount(2)
	link := box.role("link", "geofeed").first()
	link.expectAttr("href", "https://noc.acme.example/geofeed.csv")
	link.expectAttr("rel", "noopener noreferrer")
	p.noProblems()
}

// Sources that agree are not marked, and a geofeed that is not HTTPS is not
// made a link.
func TestIPDetailsAgreeing(t *testing.T) {
	w := newWorld()
	w.whereabouts["ip1"] = obj{
		"summary": "DB-IP and the network's own geofeed say US.",
		"countries": []any{obj{"country": "US", "sources": []any{"DB-IP", "Geofeed"},
			"geofeed": "http://noc.acme.example/geofeed.csv"}},
	}
	p := open(t, w, "focus=ip1")

	box := p.details().loc(".whereabouts").first()
	box.expectContains("DB-IP and the network's own geofeed say US.")
	p.details().loc(".whereabouts.disagree").expectCount(0)
	box.role("link", "geofeed").expectCount(0)

	// an asset nothing places has no such block
	p.load("focus=d1")
	p.details().loc(".whereabouts").expectCount(0)
	p.noProblems()
}
