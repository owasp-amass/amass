// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"golang.org/x/time/rate"
)

// passiveTotalNames asks PassiveTotal for example.com's names with two
// accounts, and returns those it stored and the "user lastId" of each request.
// The answers are given in turn; an empty one is a failed request.
func passiveTotalNames(t *testing.T, answers ...string) (names, asked []string) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	sess.Web().Handle("GET api.riskiq.net/pt/v2/enrichment/subdomains", func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := r.BasicAuth()
		asked = append(asked, user+" "+r.URL.Query().Get("lastId"))
		if n := len(asked); n > len(answers) || answers[n-1] == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, answers[len(asked)-1])
	})

	pt := NewPassiveTotal().(*passiveTotal)
	pt.rlimit = rate.NewLimiter(rate.Inf, 1)
	ds := &config.DataSource{Name: pt.name, Creds: map[string]*config.Credentials{
		"none": nil,
		"one":  {Name: "one", Username: "one", Apikey: "key1"},
		"two":  {Name: "two", Username: "two", Apikey: "key2"},
	}}

	e := &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	for _, ent := range pt.query(e, "example.com", ds) {
		names = append(names, ent.Asset.Key())
	}
	slices.Sort(names)
	return names, asked
}

// The pages are read until one names no other, and names outside the scope
// are left out.
func TestPassiveTotalReadsEveryPage(t *testing.T) {
	names, asked := passiveTotalNames(t, `{"success":true,"subdomains":["www","*.dev"],"lastId":"a&b"}`,
		`{"success":true,"subdomains":["mail"]}`)
	if !slices.Equal(names, []string{"dev.example.com", "mail.example.com", "www.example.com"}) {
		t.Errorf("names = %v", names)
	}
	if len(asked) != 2 || asked[0][3:] != " " || asked[1][3:] != " a&b" || asked[0][:3] != asked[1][:3] {
		t.Errorf("requests = %q, want two pages with one account", asked)
	}
}

// A page that names itself as the next one is the last.
func TestPassiveTotalStopsAtARepeatedPage(t *testing.T) {
	page := `{"success":true,"subdomains":["www"],"lastId":"same"}`
	if _, asked := passiveTotalNames(t, page, page, page, page); len(asked) != 2 {
		t.Errorf("requests = %q, want 2", asked)
	}
}

// A failed request leaves the page to the other account, and the query ends
// once each account has failed.
func TestPassiveTotalTriesTheNextAccountForTheSamePage(t *testing.T) {
	names, asked := passiveTotalNames(t, `{"success":true,"subdomains":["www"],"lastId":"p2"}`, "",
		`{"success":true,"subdomains":["mail"]}`)
	if !slices.Equal(names, []string{"mail.example.com", "www.example.com"}) {
		t.Errorf("names = %v", names)
	}
	if len(asked) != 3 || asked[1][3:] != " p2" || asked[2][3:] != " p2" || asked[1][:3] == asked[2][:3] {
		t.Errorf("requests = %q, want the second page asked for with each account", asked)
	}

	if names, asked := passiveTotalNames(t); len(names) != 0 || len(asked) != 2 {
		t.Errorf("with every request failing: names %v, requests %q", names, asked)
	}
}
