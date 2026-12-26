// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// Paths lead from a domain, an organization or any other asset to one that is
// named or to each of a type, along the relations stored, whichever way those
// point.
func TestPathsShowHowAssetsAreConnected(t *testing.T) {
	sess := plugintest.NewSession(t)
	node := &oamgen.SimpleRelation{Name: "node"}
	domain := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	www := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	addr := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("192.0.2.10"), Type: "IPv4"})
	block := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	sess.Asset(t, &oamorg.Organization{ID: "acme", Name: "Acme Holdings"})
	sess.Edge(t, domain, node, www)
	sess.Edge(t, www, &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 1, Class: 1}}, addr)
	sess.Edge(t, block, &oamgen.SimpleRelation{Name: "contains"}, addr)
	g := oamrepo.New(sess.DB(), sess.Config())

	toBlock := "example.com [FQDN]; -- node --> www.example.com [FQDN]; -- dns_record --> 192.0.2.10 [IPAddress]; " +
		"<-- contains -- 192.0.2.0/24 [Netblock]"
	for _, tt := range []struct {
		what string
		req  pathRequest
		want []string // the paths, or what the error says
		err  bool
	}{
		{"to a network", pathRequest{domain: "example.com", to: "192.0.2.0/24"}, []string{toBlock}, false},
		{"to a type", pathRequest{domain: "example.com", to: "netblock"}, []string{toBlock}, false},
		{"from any asset", pathRequest{from: "192.0.2.10", to: "example.com"},
			[]string{"192.0.2.10 [IPAddress]; <-- dns_record -- www.example.com [FQDN]; <-- node -- example.com [FQDN]"}, false},
		{"one way only", pathRequest{domain: "example.com", to: "192.0.2.0/24", direction: "out"}, nil, false},
		{"too far", pathRequest{domain: "example.com", to: "192.0.2.10", depth: 1}, nil, false},
		{"not connected", pathRequest{domain: "example.com", to: "Acme Holdings"}, nil, false},
		{"not stored", pathRequest{domain: "example.com", to: "203.0.113.7"}, []string{`no stored asset is named "203.0.113.7"`}, true},
		{"no target", pathRequest{domain: "example.com"}, []string{"-to is required"}, true},
		{"no start", pathRequest{to: "192.0.2.10"}, []string{"-d, -org or -from is required"}, true},
		{"two starts", pathRequest{domain: "example.com", from: "192.0.2.10", to: "192.0.2.0/24"}, []string{"only one of"}, true},
		{"a wrong direction", pathRequest{domain: "example.com", to: "192.0.2.10", direction: "up"}, []string{"in, out or both"}, true},
	} {
		t.Run(tt.what, func(t *testing.T) {
			var out bytes.Buffer
			err := listPaths(t.Context(), g, tt.req, "text", &out)
			if tt.err {
				if err == nil || !strings.Contains(err.Error(), tt.want[0]) {
					t.Fatalf("error = %v, want %q", err, tt.want[0])
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			parts := strings.Split(strings.TrimSpace(out.String()), "\n\n")
			if len(parts)-1 != len(tt.want) {
				t.Fatalf("%d paths, want %d:\n%s", len(parts)-1, len(tt.want), out.String())
			}
			for i, want := range tt.want {
				got := strings.Join(strings.Fields(strings.ReplaceAll(parts[i+1], "\n", "; ")), " ")
				if got != "1. "+want {
					t.Errorf("path = %q, want %q", got, want)
				}
			}
		})
	}

	var out bytes.Buffer
	if err := listPaths(t.Context(), g, pathRequest{domain: "example.com", to: "192.0.2.0/24"}, "json", &out); err != nil {
		t.Fatal(err)
	}
	var r pathsReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Paths) != 1 || len(r.Paths[0].Edges) != 3 || !r.Complete {
		t.Errorf("JSON = %s (%v)", out.String(), err)
	}
}
