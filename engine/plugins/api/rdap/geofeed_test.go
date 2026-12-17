// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/open-asset-model/network"
)

// A network's geofeed is read from a link with the relation "geofeed", or
// from a remark, and only an HTTPS URL is taken.
func TestGeofeedURL(t *testing.T) {
	const feed = "https://noc.acme.example/geofeed.csv"
	for _, tc := range []struct {
		name string
		net  *rdap.IPNetwork
		want string
	}{
		{"link", &rdap.IPNetwork{Links: []rdap.Link{{Rel: "self", Href: "https://rdap.example/ip/1"},
			{Rel: "geofeed", Href: feed, Type: "application/geofeed+csv"}}}, feed},
		{"remark", &rdap.IPNetwork{Remarks: []rdap.Remark{{Description: []string{"Office network",
			"Geofeed " + feed}}}}, feed},
		{"titled", &rdap.IPNetwork{Remarks: []rdap.Remark{{Title: "geofeed", Description: []string{feed}}}}, feed},
		{"plain http", &rdap.IPNetwork{Links: []rdap.Link{{Rel: "geofeed",
			Href: "http://noc.acme.example/geofeed.csv"}}}, ""},
		{"credentials", &rdap.IPNetwork{Links: []rdap.Link{{Rel: "geofeed",
			Href: "https://user:pw@noc.acme.example/geofeed.csv"}}}, ""},
		{"none", &rdap.IPNetwork{Remarks: []rdap.Remark{{Description: []string{"see https://noc.acme.example/"}}}}, ""},
	} {
		if got := geofeedURL(tc.net); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The geofeed a registry names is kept on the network's record.
func TestNetblockStoreKeepsTheGeofeed(t *testing.T) {
	sess := plugintest.NewSession(t)
	nb := &netblock{name: "RDAP-Netblock-Handler", plugin: NewRDAP().(*rdapPlugin)}
	block := sess.Asset(t, &network.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	resp := ipNetwork()
	resp.Links = []rdap.Link{{Rel: "geofeed", Href: "https://noc.acme.example/geofeed.csv"}}
	rec := nb.store(&et.Event{Session: sess}, resp, block)
	if rec == nil {
		t.Fatal("not stored")
	}
	tags, err := sess.DB().FindEntityTags(context.Background(), rec, time.Time{}, graph.GeofeedProperty)
	if err != nil || len(tags) != 1 || tags[0].Property.Value() != "https://noc.acme.example/geofeed.csv" {
		t.Fatalf("geofeed tags %v, %v", tags, err)
	}
}
