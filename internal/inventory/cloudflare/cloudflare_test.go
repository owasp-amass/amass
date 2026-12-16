// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testToken = "not-a-real-token"

// fakeCloudflare answers as the Cloudflare API does, a page at a time.
func fakeCloudflare(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}`)
		return
	}
	page := r.URL.Query().Get("page")
	switch r.URL.Path {
	case "/user/tokens/verify":
		_, _ = fmt.Fprint(w, `{"success":true,"errors":[],"result":{"id":"t1","status":"active"}}`)
		return
	case "/zones":
		if page == "1" {
			_, _ = fmt.Fprint(w, `{"success":true,"errors":[],"result":[{"id":"z1","name":"acme.example","status":"active"}],
"result_info":{"page":1,"per_page":50,"count":1,"total_pages":2}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"success":true,"errors":[],"result":[{"id":"z2","name":"owasp.org","status":"active"}],
"result_info":{"page":2,"per_page":50,"count":1,"total_pages":2}}`)
	case "/zones/z1/dns_records":
		_, _ = fmt.Fprint(w, `{"success":true,"errors":[],"result":[
{"name":"acme.example","type":"MX","content":"mail.acme.example","proxied":false},
{"name":"www.acme.example","type":"A","content":"198.51.100.7","proxied":true},
{"name":"api.acme.example","type":"AAAA","content":"2001:db8::7","proxied":false}],
"result_info":{"page":1,"per_page":5000,"count":3,"total_pages":1}}`)
	case "/zones/z2/dns_records":
		_, _ = fmt.Fprint(w, `{"success":true,"errors":[],"result":[{"name":"www.owasp.org","type":"CNAME","content":"owasp.example","proxied":false}],
"result_info":{"page":1,"per_page":5000,"count":1,"total_pages":1}}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"success":false,"errors":[{"code":7003,"message":"Could not route"}]}`)
	}
}

func testClient(t *testing.T, token string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(fakeCloudflare))
	t.Cleanup(srv.Close)
	c, err := New(token)
	if err != nil {
		t.Fatal(err)
	}
	c.base, c.HTTP = srv.URL, srv.Client()
	return c
}

func TestReadListsZonesAndRecords(t *testing.T) {
	s, err := testClient(t, testToken).Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 2 || s.Zones[1].Name != "owasp.org" {
		t.Fatalf("zones %+v", s.Zones)
	}
	var got []string
	for _, r := range s.Records {
		got = append(got, fmt.Sprintf("%s %s %s %v", r.Name, r.Type, r.Content, r.Proxied))
	}
	want := "acme.example MX mail.acme.example false\nwww.acme.example A 198.51.100.7 true\n" +
		"api.acme.example AAAA 2001:db8::7 false\nwww.owasp.org CNAME owasp.example false"
	if strings.Join(got, "\n") != want {
		t.Errorf("records\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}

func TestReadOnlyTheZonesNamed(t *testing.T) {
	s, err := testClient(t, testToken).Read(context.Background(), []string{"acme.example."})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 1 || len(s.Records) != 3 {
		t.Errorf("%+v", s)
	}
}

func TestRefusalSaysWhatCloudflareSaid(t *testing.T) {
	_, err := testClient(t, "wrong-token").Zones(context.Background())
	if err == nil || !strings.Contains(err.Error(), "9109 Invalid access token") || strings.Contains(err.Error(),
		"wrong-token") {
		t.Errorf("%v", err)
	}
}

func TestNewNeedsAToken(t *testing.T) {
	if _, err := New("  "); err == nil || !strings.Contains(err.Error(), "amass secrets set") {
		t.Errorf("%v", err)
	}
}

func TestCheck(t *testing.T) {
	if err := testClient(t, testToken).Check(context.Background()); err != nil {
		t.Error(err)
	}
	if err := testClient(t, "wrong-token").Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "9109") {
		t.Errorf("%v", err)
	}
}
