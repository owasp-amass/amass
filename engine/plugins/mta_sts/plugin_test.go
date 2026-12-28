// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mtasts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	"golang.org/x/time/rate"
)

func TestParseSTSPolicy(t *testing.T) {
	enforce := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mail.example.com\r\nmax_age: 604800\r\n"
	p := ParseSTSPolicy(enforce)
	if p == nil || p.Mode != "enforce" || p.MaxAge != "604800" || len(p.MX) != 2 {
		t.Fatalf("enforce policy = %+v", p)
	}

	if p := ParseSTSPolicy("version: STSv1\nmode: testing\n"); p == nil || p.Mode != "testing" {
		t.Errorf("testing policy = %+v", p)
	}
	// Not a valid STSv1 policy, or missing a mode: no policy.
	if p := ParseSTSPolicy("mode: enforce\n"); p != nil {
		t.Errorf("a policy with no version was parsed: %+v", p)
	}
	if p := ParseSTSPolicy("version: STSv1\nmax_age: 86400\n"); p != nil {
		t.Errorf("a policy with no mode was parsed: %+v", p)
	}
}

func TestStore(t *testing.T) {
	sess := plugintest.NewSession(t)
	m := NewMTASTS().(*mtaSTS)
	e := &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{}}

	s := m.store(e, "example.com", &STSPolicy{Mode: "testing", MaxAge: "604800", MX: []string{"mail.example.com"}})
	if s == nil {
		t.Fatal("the policy was not stored")
	}

	svc, ok := s.Asset.(*oamplat.Service)
	if !ok || svc.Type != "web-service" {
		t.Fatalf("stored asset %+v", s.Asset)
	}

	// The mode (and the other fields) are recorded as service properties.
	ctx := context.Background()
	tags, err := sess.DB().FindEntityTags(ctx, s, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamgen.SimpleProperty); ok {
			got[p.PropertyName] = p.PropertyValue
		}
	}
	if got["mta_sts_mode"] != "testing" || got["mta_sts_max_age"] != "604800" || got["mta_sts_mx"] != "mail.example.com" {
		t.Errorf("service properties = %v", got)
	}
}

// A policy is read from the policy host only: a redirect is not followed
// (RFC 8461, section 3.3), so the policy it leads to is not the domain's.
func TestFetchDoesNotFollowRedirects(t *testing.T) {
	sess := plugintest.NewSession(t)
	web := sess.Web()
	policy := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmax_age: 604800\r\n"
	web.Reply("GET mta-sts.example.com/.well-known/mta-sts.txt", http.StatusOK, policy)
	web.Handle("GET mta-sts.example.org/.well-known/mta-sts.txt", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://mta-sts.example.com/.well-known/mta-sts.txt", http.StatusFound)
	})

	m := NewMTASTS().(*mtaSTS)
	m.rlimit = rate.NewLimiter(rate.Inf, 1)
	e := &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{}}

	if p := m.fetch(e, "example.com"); p == nil || p.Mode != "enforce" {
		t.Errorf("the policy the host serves = %+v", p)
	}
	if p := m.fetch(e, "example.org"); p != nil {
		t.Errorf("a policy behind a redirect was read: %+v", p)
	}
	want := []string{"GET mta-sts.example.com/.well-known/mta-sts.txt",
		"GET mta-sts.example.org/.well-known/mta-sts.txt"}
	if got := web.Requests(); !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// The policy is on a host of the domain, so only an active run asks for it,
// and only for a domain in scope.
func TestOnlyAnActiveRunReadsThePolicy(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	m := NewMTASTS().(*mtaSTS)
	m.rlimit = rate.NewLimiter(rate.Inf, 1)
	e := &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{},
		Entity: sess.Asset(t, &oamdns.FQDN{Name: "_mta-sts.example.com"})}

	for _, active := range []bool{false, true} {
		sess.Config().Active = active
		if err := m.check(e); err != nil {
			t.Fatal(err)
		}
		if asked := len(sess.Web().Requests()) > 0; asked != active {
			t.Errorf("active %t: requests = %v", active, sess.Web().Requests())
		}
	}

	// a name outside the scope that the expansion policy let through
	before := len(sess.Web().Requests())
	out := &et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{},
		Entity: sess.Asset(t, &oamdns.FQDN{Name: "_mta-sts.example.net"})}
	if err := m.check(out); err != nil {
		t.Fatal(err)
	}
	if got := sess.Web().Requests()[before:]; len(got) != 0 {
		t.Errorf("a host outside the scope was asked: %v", got)
	}
}

// A policy counts only from a host whose certificate a mail server would
// accept.
func TestValidFor(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{srv.Certificate()}}

	if validFor(state, "example.com") {
		t.Error("a certificate no authority signed was accepted")
	}
	roots = x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	t.Cleanup(func() { roots = nil })
	if !validFor(state, "example.com") {
		t.Error("the host's own certificate was refused")
	}
	if validFor(state, "mta-sts.example.org") || validFor(&tls.ConnectionState{}, "example.com") {
		t.Error("another host's certificate, or none, was accepted")
	}
}
