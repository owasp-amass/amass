// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gcloud

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "not-a-real-token"

var (
	keyOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// testKey is a service account key made for the test, with the address
// of a made-up account.
func testKey(t *testing.T) Key {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
	})
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	data, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "acme-dns",
		"private_key_id": "k1", "private_key": pemKey, "client_email": "reader@acme-dns.example"})
	k, err := ParseKey(data)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// fakeGoogle checks the signed assertion as Google's sign-in does, and
// answers as Cloud DNS does, a page at a time.
type fakeGoogle struct {
	base string
	at   time.Time
}

func (f *fakeGoogle) checkAssertion(jwt string) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return err
	}
	if claims.Iss != "reader@acme-dns.example" || claims.Scope != DNSScope && claims.Scope != ComputeScope || claims.Aud != f.base+"/token" ||
		claims.Iat != f.at.Unix() || claims.Exp != f.at.Unix()+3600 {
		return fmt.Errorf("claims %+v", claims)
	}
	return nil
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		_ = r.ParseForm()
		if err := f.checkAssertion(r.PostForm.Get("assertion")); err != nil ||
			r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer"}`, testToken)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"error":{"code":401,"message":"no token","status":"UNAUTHENTICATED"}}`)
		return
	}
	switch r.URL.Path {
	case "/projects/acme-dns/managedZones":
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = fmt.Fprint(w, `{"managedZones":[{"name":"acme","dnsName":"acme.example.","visibility":"public"}],
"nextPageToken":"p2"}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"managedZones":[{"name":"inside","dnsName":"inside.acme.example.","visibility":"private"},
{"name":"owasp","dnsName":"owasp.org.","visibility":"public"}]}`)
	case "/projects/acme-dns/managedZones/acme/rrsets":
		_, _ = fmt.Fprint(w, `{"rrsets":[{"name":"acme.example.","type":"NS","rrdatas":["ns-cloud-a1.example."]},
{"name":"www.acme.example.","type":"A","rrdatas":["198.51.100.7","198.51.100.8"]}]}`)
	case "/projects/acme-dns/managedZones/owasp/rrsets":
		_, _ = fmt.Fprint(w, `{"rrsets":[{"name":"www.owasp.org.","type":"AAAA","rrdatas":["2001:db8::7"]}]}`)
	case "/compute/projects/acme-dns/aggregated/addresses":
		_, _ = fmt.Fprint(w, `{"items":{
"global":{"addresses":[{"name":"used","address":"198.51.100.29","addressType":"EXTERNAL","users":["x"]}]},
"regions/us-east1":{"addresses":[{"name":"spare","address":"198.51.100.30","addressType":"EXTERNAL"},
 {"name":"inner","address":"10.0.0.5","addressType":"INTERNAL","users":["y"]}]},
"regions/europe-west1":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`)
	case "/compute/projects/acme-dns/aggregated/instances":
		_, _ = fmt.Fprint(w, `{"items":{"zones/us-east1-b":{"instances":[{"name":"vm-1","networkInterfaces":[
{"networkIP":"10.0.0.9","accessConfigs":[{"natIP":"198.51.100.31"}],"ipv6AccessConfigs":[{"externalIpv6":"2001:db8::31"}]}]},
{"name":"vm-2","networkInterfaces":[{"networkIP":"10.0.0.10"}]}]}}}`)
	case "/compute/projects/acme-dns/aggregated/forwardingRules":
		_, _ = fmt.Fprint(w, `{"items":{"regions/us-east1":{"forwardingRules":[
{"name":"web-lb","IPAddress":"198.51.100.32","loadBalancingScheme":"EXTERNAL_MANAGED"},
{"name":"inner-lb","IPAddress":"10.0.0.20","loadBalancingScheme":"INTERNAL"}]}}}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"error":{"code":404,"message":"The managed zone was not found.","status":"NOT_FOUND"}}`)
	}
}

func testClient(t *testing.T, k Key, project, scope string) *Client {
	t.Helper()
	f := &fakeGoogle{at: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.base = srv.URL
	c, err := New(k, project, scope)
	if err != nil {
		t.Fatal(err)
	}
	c.dnsAPI, c.computeAPI, c.tokenURI, c.HTTP = srv.URL, srv.URL+"/compute", srv.URL+"/token", srv.Client()
	c.now = func() time.Time { return f.at }
	return c
}

func TestReadListsPublicZonesAndTheirRecords(t *testing.T) {
	s, err := testClient(t, testKey(t), "", DNSScope).Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 2 || s.Zones[0].Name != "acme.example" || s.Zones[1].Name != "owasp.org" || s.Private != 1 {
		t.Fatalf("zones %+v, private %d", s.Zones, s.Private)
	}
	var got []string
	for _, r := range s.Records {
		got = append(got, r.Name+" "+r.Type+" "+strings.Join(r.Values, ","))
	}
	want := "acme.example NS ns-cloud-a1.example.\nwww.acme.example A 198.51.100.7,198.51.100.8\nwww.owasp.org AAAA 2001:db8::7"
	if strings.Join(got, "\n") != want {
		t.Errorf("records\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}

func TestRefusalsSayWhy(t *testing.T) {
	c := testClient(t, testKey(t), "", DNSScope)
	if _, err := c.Records(context.Background(), "gone"); err == nil || !strings.Contains(err.Error(),
		"NOT_FOUND The managed zone was not found.") {
		t.Errorf("%v", err)
	}
	// a key the sign-in does not take
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c = testClient(t, testKey(t), "", DNSScope)
	c.signer = other
	if _, err := c.Zones(context.Background()); err == nil || !strings.Contains(err.Error(), "Invalid JWT Signature") {
		t.Errorf("%v", err)
	}
}

func TestKeysAndProjects(t *testing.T) {
	if _, err := ParseKey([]byte(`{"type":"authorized_user","client_id":"x"}`)); err == nil ||
		!strings.Contains(err.Error(), "authorized_user") {
		t.Errorf("a user's credentials were taken as a service account's: %v", err)
	}
	if _, err := ParseKey([]byte("not json")); err == nil {
		t.Error("a key that is not JSON was taken")
	}
	k := testKey(t)
	if c, err := New(k, "other-project", DNSScope); err != nil || c.project != "other-project" {
		t.Errorf("the project named: %v", err)
	}
	k.ProjectID = ""
	if _, err := New(k, "", DNSScope); err == nil || !strings.Contains(err.Error(), "the project setting") {
		t.Errorf("no project: %v", err)
	}
	k = testKey(t)
	k.PrivateKey = "not a key"
	if _, err := New(k, "", DNSScope); err == nil {
		t.Error("a private key that is not PEM was taken")
	}
}

func TestCheck(t *testing.T) {
	c := testClient(t, testKey(t), "", ComputeScope)
	if err := c.Check(context.Background()); err != nil || c.token == "" {
		t.Errorf("%v", err)
	}
}
