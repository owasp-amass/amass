// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The ports a source saw are asked for only when the probes may try them:
// in an active run, of an address in scope, with the ports not narrowed.
func TestReportedPorts(t *testing.T) {
	src := PortSource{
		Request: func(addr string, cred *config.Credentials) *amasshttp.Request {
			if cred.Apikey == "" {
				return nil
			}
			return &amasshttp.Request{URL: "https://ports.example.net/" + addr}
		},
		Parse: func(body string) ([]int, error) {
			var ports []int
			for _, f := range strings.Fields(body) {
				p, err := strconv.Atoi(f)
				if err != nil {
					return nil, err
				}
				ports = append(ports, p)
			}
			return ports, nil
		},
	}

	for _, tt := range []struct {
		name, addr, key string
		active          bool
		ports           []int
		status          int
		want            []int
		asked           int
	}{
		{"an active run", "198.51.100.4", "k", true, nil, http.StatusOK, []int{22, 7001}, 1},
		{"a passive run", "198.51.100.4", "k", false, nil, http.StatusOK, nil, 0},
		{"an address out of scope", "203.0.113.4", "k", true, nil, http.StatusOK, nil, 0},
		{"no key", "198.51.100.4", "", true, nil, http.StatusOK, nil, 0},
		{"ports narrowed", "198.51.100.4", "k", true, []int{80, 443}, http.StatusOK, nil, 0},
		{"an address the source does not know", "198.51.100.4", "k", true, nil, http.StatusNotFound, nil, 1},
	} {
		sess := plugintest.NewSession(t)
		sess.TTL(60)
		cfg := sess.Config()
		cfg.Active = tt.active
		if tt.ports != nil {
			cfg.Scope.Ports = tt.ports
		}
		cfg.DataSrcConfigs = &config.DataSourceConfig{Datasources: []*config.DataSource{
			{Name: "TestPorts", Creds: map[string]*config.Credentials{"a": {Apikey: tt.key}}}}}
		sess.Scope().Add(&oamnet.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"})
		sess.Web().Reply("GET ports.example.net/"+tt.addr, tt.status, "7001 22 22 70000")

		e := &et.Event{Session: sess, Entity: sess.Asset(t,
			&oamnet.IPAddress{Address: netip.MustParseAddr(tt.addr), Type: "IPv4"})}
		s := newPortSearch("TestPorts", src)
		// asked again, it finds the address done
		for range 2 {
			if err := s.check(e); err != nil {
				t.Fatal(err)
			}
		}
		if got := ReportedPorts(e); !slices.Equal(got, tt.want) {
			t.Errorf("%s: ports = %v, want %v", tt.name, got, tt.want)
		}
		if got := len(sess.Web().Requests()); got != tt.asked {
			t.Errorf("%s: asked %d times, want %d", tt.name, got, tt.asked)
		}
	}
}
