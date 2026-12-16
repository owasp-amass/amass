// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testSecret = "not-a-real-secret"
	testToken  = "not-a-real-token"
	zoneID     = "/subscriptions/sub-1/resourceGroups/dns/providers/Microsoft.Network/dnszones/acme.example"
)

var testAccount = Account{Tenant: "tenant-1", ClientID: "app-1", ClientSecret: testSecret, Subscription: "sub-1"}

// fakeAzure answers as the sign-in and the management API do. Its
// address is base, which the second page of zones is named at.
type fakeAzure struct {
	base      string
	signIns   atomic.Int32
	elsewhere string
}

func (f *fakeAzure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/tenant-1/oauth2/v2.0/token" {
		f.signIns.Add(1)
		_ = r.ParseForm()
		if r.Method != http.MethodPost || r.PostForm.Get("client_secret") != testSecret ||
			r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != "app-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"token_type":"Bearer","access_token":%q}`, testToken)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken || (r.URL.Query().Get("api-version") != dnsVersion && r.URL.Query().Get("api-version") != ipVersion &&
		r.URL.Query().Get("api-version") != subVersion) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"error":{"code":"AuthenticationFailed","message":"no token"}}`)
		return
	}
	switch r.URL.Path {
	case "/subscriptions/sub-1":
		_, _ = fmt.Fprint(w, `{"subscriptionId":"sub-1","state":"Enabled"}`)
		return
	case "/subscriptions/sub-1/providers/Microsoft.Network/dnszones":
		if r.URL.Query().Get("page") == "" {
			next := f.base
			if f.elsewhere != "" {
				next = f.elsewhere
			}
			_, _ = fmt.Fprintf(w, `{"value":[{"id":%q,"name":"acme.example","properties":{"zoneType":"Public"}}],
"nextLink":%q}`, zoneID, next+r.URL.Path+"?api-version="+dnsVersion+"&page=2")
			return
		}
		_, _ = fmt.Fprint(w, `{"value":[{"id":"/subscriptions/sub-1/x/dnszones/old.example","name":"old.example",
"properties":{"zoneType":"Private"}}]}`)
	case zoneID + "/recordsets":
		_, _ = fmt.Fprint(w, `{"value":[
{"name":"@","type":"Microsoft.Network/dnszones/NS","properties":{"fqdn":"acme.example."}},
{"name":"www","type":"Microsoft.Network/dnszones/A","properties":{"fqdn":"www.acme.example.",
 "ARecords":[{"ipv4Address":"198.51.100.7"}]}},
{"name":"api","type":"Microsoft.Network/dnszones/AAAA","properties":{"fqdn":"api.acme.example.",
 "AAAARecords":[{"ipv6Address":"2001:db8::7"}]}},
{"name":"docs","type":"Microsoft.Network/dnszones/CNAME","properties":{"fqdn":"docs.acme.example.",
 "CNAMERecord":{"cname":"owasp.org"}}},
{"name":"shop","type":"Microsoft.Network/dnszones/A","properties":{"fqdn":"shop.acme.example.",
 "targetResource":{"id":"/subscriptions/sub-1/resourceGroups/web/providers/Microsoft.Network/publicIPAddresses/shop"}}}]}`)
	case "/subscriptions/sub-1/providers/Microsoft.Network/publicIPAddresses":
		_, _ = fmt.Fprint(w, `{"value":[
{"name":"web","properties":{"ipAddress":"198.51.100.20","dnsSettings":{"fqdn":"web.eastus.cloudapp.example"},
 "ipConfiguration":{"id":"/subscriptions/sub-1/x/nic1/ipConfigurations/c1"}}},
{"name":"spare","properties":{"ipAddress":"198.51.100.21","ipConfiguration":null}},
{"name":"new","properties":{}}]}`)
	case "/subscriptions/sub-1/providers/Microsoft.Network/publicIPPrefixes":
		_, _ = fmt.Fprint(w, `{"value":[{"name":"p1","properties":{"ipPrefix":"203.0.113.0/28"}}]}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"error":{"code":"ResourceNotFound","message":"none"}}`)
	}
}

func testClient(t *testing.T, a Account) (*Client, *fakeAzure) {
	t.Helper()
	f := &fakeAzure{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.base = srv.URL
	c, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	c.login, c.manage, c.HTTP = srv.URL, srv.URL, srv.Client()
	return c, f
}

func TestReadListsPublicZonesAndTheirRecords(t *testing.T) {
	c, f := testClient(t, testAccount)
	s, err := c.Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 1 || s.Zones[0].Name != "acme.example" || f.signIns.Load() != 1 {
		t.Fatalf("zones %+v, sign-ins %d", s.Zones, f.signIns.Load())
	}
	var got []string
	for _, r := range s.Records {
		got = append(got, fmt.Sprintf("%s %s %s %v", r.Name, r.Type, strings.Join(r.Values, ","), r.Alias != ""))
	}
	want := "acme.example NS  false\nwww.acme.example A 198.51.100.7 false\napi.acme.example AAAA 2001:db8::7 false\n" +
		"docs.acme.example CNAME owasp.org false\nshop.acme.example A  true"
	if strings.Join(got, "\n") != want {
		t.Errorf("records\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}

// A next page Azure names away from the management API is not asked
// for, so the token goes nowhere else.
func TestNextPageElsewhereIsRefused(t *testing.T) {
	c, f := testClient(t, testAccount)
	f.elsewhere = "https://elsewhere.example"
	if _, err := c.Zones(context.Background()); err == nil || !strings.Contains(err.Error(), "away from") {
		t.Errorf("%v", err)
	}
}

func TestSignInRefusalSaysWhy(t *testing.T) {
	a := testAccount
	a.ClientSecret = "wrong-secret"
	c, _ := testClient(t, a)
	_, err := c.Zones(context.Background())
	if err == nil || !strings.Contains(err.Error(), "AADSTS7000215") || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("%v", err)
	}
}

func TestNewNamesWhatIsMissing(t *testing.T) {
	_, err := New(Account{Tenant: "tenant-1"})
	if err == nil || !strings.Contains(err.Error(), "subscription") || !strings.Contains(err.Error(), "AzureDNS username") ||
		strings.Contains(err.Error(), "directory ID") {
		t.Errorf("%v", err)
	}
	if _, err := New(Account{Tenant: "../x", ClientID: "a", ClientSecret: "b", Subscription: "c"}); err == nil {
		t.Error("a tenant with a path in it was taken")
	}
}

func TestCheck(t *testing.T) {
	c, f := testClient(t, testAccount)
	if err := c.Check(context.Background()); err != nil || f.signIns.Load() != 1 {
		t.Errorf("%v %d", err, f.signIns.Load())
	}
	a := testAccount
	a.ClientSecret = "wrong-secret"
	c, _ = testClient(t, a)
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "AADSTS7000215") {
		t.Errorf("%v", err)
	}
}
