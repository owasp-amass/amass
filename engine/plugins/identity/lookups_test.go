// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/time/rate"
)

// A lookup Microsoft does not answer is logged with the reason, and the
// domain is asked about again the next time it comes by. Once Microsoft has
// answered both lookups, even that the domain has no tenant, the domain is
// not asked about again within the TTL.
func TestMicrosoftLookupsAreAskedAgainAfterAFailure(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var logs bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))

	var down atomic.Bool
	down.Store(true)
	sess.Web().Handle("login.microsoftonline.com/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case strings.Contains(r.URL.Path, "openid-configuration"):
			// what Microsoft answers for a domain with no tenant
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_tenant"}`)
		default:
			_, _ = io.WriteString(w, `<RealmInfo><NameSpaceType>Unknown</NameSpaceType></RealmInfo>`)
		}
	})

	p := newIdentity("Microsoft-Identity", kindMicrosoft)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	e := &et.Event{Session: sess, Entity: apex}
	asked := func(want int) {
		t.Helper()
		if err := p.check(e); err != nil {
			t.Fatal(err)
		}
		if reqs := sess.Web().Requests(); len(reqs) != want {
			t.Fatalf("%d requests so far, want %d: %v", len(reqs), want, reqs)
		}
	}

	asked(2)
	if out := logs.String(); !strings.Contains(out, "Entra tenant lookup failed") ||
		!strings.Contains(out, "sign-in realm lookup failed") || !strings.Contains(out, "status 503") {
		t.Fatalf("the failed lookups were not logged with their reason:\n%s", out)
	}
	// not marked as asked: both lookups are made again
	asked(4)

	down.Store(false)
	asked(6)
	// answered, with no tenant: not asked again
	asked(6)
	if n := strings.Count(logs.String(), "lookup failed"); n != 4 {
		t.Errorf("%d failed lookups were logged, want the 4 that failed:\n%s", n, logs.String())
	}
}

// The discovery document and the federation metadata are on the
// organization's own hosts, so only an active run asks for them.
func TestOnlyAnActiveRunAsksTheOrganizationsHosts(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	p := newIdentity("Identity", kindDiscovery)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	login := sess.Asset(t, &oamdns.FQDN{Name: "login.example.com"})
	sess.Edge(t, login, &oamgen.SimpleRelation{Name: "identity_provider"},
		sess.Asset(t, &oamdns.FQDN{Name: "adfs.example.com"}))
	e := &et.Event{Session: sess, Entity: login, Dispatcher: &plugintest.Dispatcher{}}

	for active, want := range map[bool]int{false: 0, true: 2} {
		sess.Config().Active = active
		before := len(sess.Web().Requests())
		if err := errors.Join(p.check(e), p.providers(e)); err != nil {
			t.Fatal(err)
		}
		if got := sess.Web().Requests()[before:]; len(got) != want {
			t.Errorf("active %t: requests = %v, want %d", active, got, want)
		}
	}

	// A sign-in host outside the scope, and the federation server it
	// names, are asked nothing: a probe stays inside the footprint.
	sess.Config().Active = true
	out := sess.Asset(t, &oamdns.FQDN{Name: "login.example.net"})
	sess.Edge(t, out, &oamgen.SimpleRelation{Name: "identity_provider"},
		sess.Asset(t, &oamdns.FQDN{Name: "adfs.example.net"}))
	before := len(sess.Web().Requests())
	oe := &et.Event{Session: sess, Entity: out, Dispatcher: &plugintest.Dispatcher{}}
	if err := errors.Join(p.check(oe), p.providers(oe)); err != nil {
		t.Fatal(err)
	}
	if got := sess.Web().Requests()[before:]; len(got) != 0 {
		t.Errorf("hosts outside the scope were asked: %v", got)
	}
}
