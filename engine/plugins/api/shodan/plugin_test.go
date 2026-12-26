// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package shodan

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

func TestRequest(t *testing.T) {
	if r := request("http.favicon.hash:-123", &config.Credentials{Username: "u"}); r != nil {
		t.Errorf("a request was built without an API key: %+v", r)
	}
	r := request("http.favicon.hash:-123", &config.Credentials{Apikey: "k&y"})
	if r == nil {
		t.Fatal("no request")
	}
	if want := searchURL + "?key=k%26y&query=http.favicon.hash%3A-123"; r.URL != want {
		t.Errorf("URL = %q, want %q", r.URL, want)
	}
	if Source.Name != "Shodan" || NewShodan().Name() != "Shodan" {
		t.Error("the plugin is not named Shodan")
	}
}

func TestNames(t *testing.T) {
	if r := nameRequest("example.com", &config.Credentials{Username: "u"}, 1); r != nil {
		t.Error("a request was built without an API key")
	}
	r := nameRequest("example.com", &config.Credentials{Apikey: "k&y"}, 2)
	if want := domainURL + "example.com?key=k%26y&page=2"; r == nil || r.URL != want {
		t.Errorf("request = %+v, want %q", r, want)
	}

	names, more, err := parseNames("example.com", `{"domain":"example.com","subdomains":["www","a.b"],"more":true}`)
	if want := []string{"www.example.com", "a.b.example.com"}; err != nil || !more || !slices.Equal(names, want) {
		t.Errorf("parseNames = %q, %t, %v, want %q", names, more, err, want)
	}
}

func TestPorts(t *testing.T) {
	if r := portRequest("198.51.100.4", &config.Credentials{Username: "u"}); r != nil {
		t.Error("a request was built without an API key")
	}
	r := portRequest("198.51.100.4", &config.Credentials{Apikey: "k&y"})
	if want := hostURL + "198.51.100.4?key=k%26y&minify=true"; r == nil || r.URL != want {
		t.Errorf("request = %+v, want %q", r, want)
	}
	if got, err := parsePorts(`{"ip_str":"198.51.100.4","ports":[22,7001]}`); err != nil || !slices.Equal(got, []int{22, 7001}) {
		t.Errorf("parsePorts = %v, %v", got, err)
	}
}
