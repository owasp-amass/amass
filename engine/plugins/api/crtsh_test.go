// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// crt.sh gives the certificates of a domain's hosts only when it is asked
// with a wildcard before the domain. The names in scope are stored once
// each, without their wildcard label.
func TestCrtshAsksForTheHostsOfADomain(t *testing.T) {
	sess := apiSession(t)
	var asked string
	sess.Web().Handle("crt.sh/", func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query().Get("q")
		_, _ = fmt.Fprint(w, `[{"name_value":"www.example.com\n*.dev.example.com"},{"name_value":"WWW.example.com\nout.example.org"}]`)
	})

	c := &crtsh{name: "crt.sh", rlimit: rate.NewLimiter(rate.Inf, 1), source: &et.Source{Name: "crt.sh", Confidence: 100}}
	var got []string
	for _, ent := range c.query(&et.Event{Session: sess}, "example.com") {
		got = append(got, ent.Asset.(*oamdns.FQDN).Name)
	}
	slices.Sort(got)
	if got = slices.Compact(got); !slices.Equal(got, []string{"dev.example.com", "www.example.com"}) {
		t.Errorf("names = %v", got)
	}
	if asked != "%.example.com" {
		t.Errorf("asked for %q", asked)
	}
}
