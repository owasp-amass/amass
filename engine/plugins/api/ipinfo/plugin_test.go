// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ipinfo

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// ipinfoSession answers with answer, only when the token comes in the
// header, and records the paths asked.
func ipinfoSession(t *testing.T, answer string) (*plugin, *plugintest.Session, *[]string) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var asked []string
	sess.Web().Handle("GET api.ipinfo.io/lite/", func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.String())
		if r.Header.Get("Authorization") != "Bearer test-token" || strings.Contains(r.URL.RawQuery, "token") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, answer)
	})
	p := NewIPinfo().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

func address(t *testing.T, sess *plugintest.Session, ip string) *dbt.Entity {
	t.Helper()
	return sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr(ip), Type: "IPv4"})
}

func countries(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []string {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, graph.GeoCountryProperty)
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		out = append(out, tag.Property.Value())
	}
	return out
}

// With a token, the country IPinfo Lite names is kept, asked once; the
// token goes in the header.
func TestIPinfoStatesTheCountry(t *testing.T) {
	p, sess, asked := ipinfoSession(t, `{"ip":"198.51.100.7","asn":"AS64500","as_name":"Acme Example",`+
		`"as_domain":"acme.example","country_code":"US","country":"United States"}`)
	sess.APIKeys("IPinfo", "test-token")
	a := address(t, sess, "198.51.100.7")
	for range 2 {
		if err := p.check(&et.Event{Entity: a, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	if got := countries(t, sess, a); !slices.Equal(got, []string{"US"}) {
		t.Errorf("countries %v", got)
	}
	if len(*asked) != 1 {
		t.Errorf("asked %v", *asked)
	}
}

// Without a token nothing is asked; a bogon answer names no country.
func TestIPinfoNeedsATokenAndACountry(t *testing.T) {
	p, sess, asked := ipinfoSession(t, `{"ip":"198.51.100.7","bogon":true}`)
	a := address(t, sess, "198.51.100.7")
	if err := p.check(&et.Event{Entity: a, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 0 {
		t.Fatalf("asked without a token: %v", *asked)
	}
	sess.APIKeys("IPinfo", "test-token")
	if err := p.check(&et.Event{Entity: a, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := countries(t, sess, a); len(got) != 0 || len(*asked) != 1 {
		t.Errorf("countries %v, asked %v", got, *asked)
	}
}
