// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fofa

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/config"
)

func TestRequest(t *testing.T) {
	for _, cred := range []*config.Credentials{{Username: "me@example.com"}, {Apikey: "k"}} {
		if r := request("aWNvbl9oYXNo", cred); r != nil {
			t.Errorf("a request was built without an email and API key: %+v", cred)
		}
	}
	r := request("aWNvbl9oYXNoPSItMTIzIg==", &config.Credentials{Username: "me@example.com", Apikey: "k1"})
	if r == nil {
		t.Fatal("no request")
	}
	want := searchURL + "?fields=ip,port&size=100&page=1&email=me%40example.com&key=k1&qbase64=aWNvbl9oYXNoPSItMTIzIg%3D%3D"
	if r.URL != want {
		t.Errorf("URL = %q, want %q", r.URL, want)
	}
	if NewFOFA().Name() != "FOFA" {
		t.Error("the plugin is not named FOFA")
	}
}

func TestNames(t *testing.T) {
	if r := nameRequest("example.com", &config.Credentials{Apikey: "k"}, 1); r != nil {
		t.Error("a request was built without an email")
	}
	r := nameRequest("example.com", &config.Credentials{Username: "me@example.com", Apikey: "k1"}, 2)
	want := searchURL + "?fields=host&size=500&page=2&email=me%40example.com&key=k1&qbase64=ZG9tYWluPSJleGFtcGxlLmNvbSI%3D"
	if r == nil || r.URL != want {
		t.Errorf("request = %+v, want %q", r, want)
	}

	names, more, err := parseNames("example.com", `{"error":false,"size":2,"results":["https://a.example.com","b.example.com:8080"]}`)
	if err != nil || more || len(names) != 2 {
		t.Errorf("parseNames = %q, %t, %v", names, more, err)
	}
	if _, _, err := parseNames("example.com", `{"error":true,"errmsg":"no points left"}`); err == nil ||
		!strings.Contains(err.Error(), "no points left") {
		t.Errorf("a refused request gave %v", err)
	}
}
