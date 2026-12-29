// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigAddDomains(t *testing.T) {
	type args struct {
		domains []string
	}
	tests := []struct {
		name      string
		args      args
		wantFound bool
	}{
		{
			name:      "success",
			args:      args{[]string{"utica.edu", "www.utica.edu"}},
			wantFound: true,
		},
		{
			name:      "empty space",
			args:      args{[]string{"  "}},
			wantFound: false,
		},
		{
			name:      "missing label",
			args:      args{[]string{"owasp"}},
			wantFound: false,
		},
		{
			name:      "empty label",
			args:      args{[]string{"owasp."}},
			wantFound: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewConfig() // Use NewConfig() instead of new(Config)
			c.AddDomains(tt.args.domains...)
			for _, d := range tt.args.domains {
				var found bool
				for _, d2 := range c.Domains() {
					if d == d2 {
						found = true
					}
				}
				if !found && tt.wantFound {
					t.Errorf("Config.AddDomains() error = domain %v missing from config.domains", d)
				}
			}
		})
	}
}

// Settings that no port, address or autonomous system can have are refused.
func TestScopeValuesAreChecked(t *testing.T) {
	// one past the largest AS number. It is no constant, so that this file
	// also builds where an int is 32 bits and cannot hold it: there it is
	// 0, which is no AS number either
	pastTheLargest := int64(4294967296)

	for _, tt := range []struct {
		scope Scope
		ok    bool
	}{
		{Scope{PortsRaw: []any{443, "8443", "8000-8100"}, IP: []string{"192.0.2.1-9"}, ASNs: []int{64496}}, true},
		{Scope{PortsRaw: []any{0}}, false},
		{Scope{PortsRaw: []any{70000}}, false},
		{Scope{PortsRaw: []any{80.5}}, false},
		{Scope{PortsRaw: []any{"80-90000000"}}, false},
		{Scope{PortsRaw: []any{"90-80"}}, false},
		{Scope{IP: []string{"not-an-address"}}, false},
		{Scope{IP: []string{"host-5"}}, false},
		{Scope{IP: []string{"192.0.2.1-300"}}, false},
		{Scope{ASNs: []int{-64496}}, false},
		{Scope{ASNs: []int{int(pastTheLargest)}}, false},
	} {
		if err := tt.scope.populate(); (err == nil) != tt.ok {
			t.Errorf("populate of %+v: %v", tt.scope, err)
		}
	}
}

func TestLoadScopeSettings(t *testing.T) {
	type args struct {
		cfg []byte
	}

	tests := []struct {
		name          string
		args          args
		wantErr       bool
		assertionFunc func(*testing.T, *Config)
	}{
		{
			name: "failure - invalid address range",
			args: args{cfg: []byte(`
scope:
  ips:
    - 1.2.3.4-1.1.1.1`)},
			wantErr: true,
			assertionFunc: func(t *testing.T, c *Config) {
			},
		},
		{
			name: "success - valid IPv4 addresses",
			args: args{cfg: []byte(`
scope:
  ips:
    - 1.2.3.4
    - 0.0.0.0
    - 255.255.255.255`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
				if len(c.Scope.Addresses) != 3 {
					t.Errorf("failed to load addresses")
				}
			},
		},
		{
			name: "success - valid IPv6 addresses",
			args: args{cfg: []byte(`
scope:
  ips:
    - '::'
    - '1111:2222:3333:4444:5555:6666:7777:8888'
    - '1:2:0001:deca:f000:00c0:ff:ee'`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
				if len(c.Scope.Addresses) != 3 {
					t.Errorf("failed to load addresses %v", c.Scope.Addresses)
				}
			},
		},
		{
			name: "success - valid cidr",
			args: args{cfg: []byte(`
scope:
  cidrs:
    - 1.2.3.4/8`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
				if len(c.Scope.CIDRStrings) != 1 {
					t.Errorf("failed to load cidr")
				}
			},
		},
		{
			name: "success - valid asn",
			args: args{cfg: []byte(`
scope:
  asns:
    - 26808`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
			},
		},
		{
			name: "success - valid domain in scope domains",
			args: args{cfg: []byte(`
scope:
  domains:
    - owasp.org`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
			},
		},
		{
			name: "success - valid subdomain in section scope.blacklisted",
			args: args{cfg: []byte(`
scope:
  blacklist:
    - gopher.example.com`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
			},
		},
		{
			name: "success - valid ports in section with range in scope.PortsRaw",
			args: args{cfg: []byte(`
scope:
  ports: # ports to be used when actively reaching a service
    - "80"
    - 443
    - 8080-8088`)},
			wantErr: false,
			assertionFunc: func(t *testing.T, c *Config) {
				if len(c.Scope.Ports) != 11 {
					t.Errorf("failed to load ports")
				}
				expected := map[int]struct{}{
					80:   {},
					443:  {},
					8080: {},
					8081: {},
					8082: {},
					8083: {},
					8084: {},
					8085: {},
					8086: {},
					8087: {},
					8088: {},
				}
				for _, v := range c.Scope.Ports {
					if _, ok := expected[v]; !ok {
						t.Errorf("failed to load ports")
					}
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewConfig()

			// Create a temporary file and write the config data to it
			tmpfile, err := os.CreateTemp("", "config")
			if err != nil {
				t.Fatal(err)
			}

			// Obtain the absolute path of the file
			absPath, err := filepath.Abs(tmpfile.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Remove(absPath) }() // clean up

			if _, err := tmpfile.Write(tt.args.cfg); err != nil {
				t.Fatal(err)
			}
			if err := tmpfile.Close(); err != nil {
				t.Fatal(err)
			}

			// Call LoadScopeSettings with the absolute file path
			err = c.LoadSettings(absPath)

			if (err != nil) != tt.wantErr {
				t.Errorf(" %v error = %v", tt.name, err)
			}

			tt.assertionFunc(t, c)
		})
	}
}
