// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"reflect"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A web service's probed answer and a URL's crawled one read the same way:
// header names in lower case, cookies by name and flags.
func TestHTTPAnswerFromEitherCollector(t *testing.T) {
	svc := graph.Asset{ID: "s", Type: "Service", Content: map[string]any{
		"service_type": "web-service",
		"attributes": map[string][]string{
			"Server":        {"nginx/1.25.3"},
			"Set-Cookie":    {"sid=a1b2c3; Path=/; Secure; HttpOnly", "pref=x; Path=/"},
			"X-Powered-By ": {" PHP/8.2 "},
		}}}
	probed := serviceAnswer(svc)

	ev := graph.Evidence{Kind: httpResponseKind, Property: map[string]any{"status": 200,
		"headers": map[string][]string{"Server": {"nginx/1.25.3"},
			"Set-Cookie": {"sid; Path=/; Secure; HttpOnly", "pref; Path=/"}}}}
	crawled, ok := responseAnswer(ev)
	if !ok || crawled.Status != 200 {
		t.Fatalf("the crawled answer was not read: %+v, %v", crawled, ok)
	}

	want := []answerCookie{{Name: "sid", Secure: true, HTTPOnly: true}, {Name: "pref"}}
	for name, a := range map[string]httpAnswer{"probed": probed, "crawled": crawled} {
		if got := a.cookies(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s cookies = %+v, want %+v", name, got, want)
		}
		if !a.insecureCookie() {
			t.Errorf("%s: a cookie without its flags was not found", name)
		}
		if h := a.joined(); h["server"] != "nginx/1.25.3" || h["set-cookie"] != "" {
			t.Errorf("%s joined = %v", name, h)
		}
	}
	if probed.Status != 0 {
		t.Errorf("a web service's answer has no stored status: %d", probed.Status)
	}
	if got := probed.named([]string{"server", "x-powered-by"}); !slices.Equal(got,
		[]string{"server: nginx/1.25.3", "x-powered-by: PHP/8.2"}) {
		t.Errorf("named = %v", got)
	}
}

// Evidence of another kind, an answer with no status, and a service with no
// stored answer read as nothing.
func TestHTTPAnswerNothingStored(t *testing.T) {
	for _, ev := range []graph.Evidence{
		{Kind: "SimpleProperty", Property: map[string]any{"property_name": "title", "property_value": "Home"}},
		{Kind: httpResponseKind, Property: map[string]any{"headers": map[string][]string{"Server": {"x"}}}},
	} {
		if a, ok := responseAnswer(ev); ok {
			t.Errorf("%s read as an answer: %+v", ev.Kind, a)
		}
	}
	a := serviceAnswer(graph.Asset{ID: "s", Type: "Service", Content: map[string]any{"service_type": "web-service"}})
	if len(a.Header) != 0 || a.insecureCookie() || len(a.cookies()) != 0 {
		t.Errorf("a service with no answer read as %+v", a)
	}
	// a hardened cookie is not insecure, and a Set-Cookie without a name
	// sets no cookie
	ok := newHTTPAnswer(0, map[string][]string{"Set-Cookie": {"id=1; Secure; HttpOnly", "=x; Path=/"}})
	if ok.insecureCookie() || len(ok.cookies()) != 1 {
		t.Errorf("cookies = %+v", ok.cookies())
	}
}
