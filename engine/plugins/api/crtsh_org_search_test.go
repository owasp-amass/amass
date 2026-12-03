// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// A search that fails is logged with the reason, and the organization is
// asked about again the next time it comes by. A search that answers is
// logged with what it held, stored, and not made again.
func TestCrtshOrgSearchOutcomes(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var logs bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))

	var down atomic.Bool
	down.Store(true)
	sess.Web().Handle("crt.sh/", func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `[
		  {"issuer_name":"C=US, O=Example Trust, CN=Example CA 1","common_name":"www.example.net",
		   "name_value":"Example Widgets Inc","not_before":"2026-01-02T00:00:00",
		   "not_after":"2027-01-02T23:59:59","serial_number":"aa11"},
		  {"common_name":"shop.example.org","name_value":"Example Widgets Inc","serial_number":"bb22"}
		]`)
	})

	c := NewCrtshOrg().(*crtshOrg)
	c.rlimit = rate.NewLimiter(rate.Inf, 1)
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Example Widgets Inc"})
	e := &et.Event{Session: sess, Entity: org}
	check := func() {
		t.Helper()
		if err := c.check(e); err != nil {
			t.Fatal(err)
		}
	}

	check()
	if out := logs.String(); !strings.Contains(out, "organization certificate search failed") ||
		!strings.Contains(out, "status 502") {
		t.Fatalf("the failure was not logged with its reason:\n%s", out)
	}

	down.Store(false)
	check()
	if out := logs.String(); !strings.Contains(out, "organization certificate search answered") ||
		!strings.Contains(out, "certificates=2") || !strings.Contains(out, "names=2") ||
		!strings.Contains(out, "stored=2") {
		t.Fatalf("the answer was not logged with its counts:\n%s", out)
	}
	for _, name := range []string{"www.example.net", "shop.example.org"} {
		ents, err := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 1,
			dbt.ContentFilters{"name": name})
		if err != nil || len(ents) != 1 {
			t.Errorf("%s was not stored: %v", name, err)
		}
	}

	check()
	if reqs := sess.Web().Requests(); len(reqs) != 2 {
		t.Errorf("requests = %v, want the failed search and the one that answered", reqs)
	}
}

// A crt.sh entry becomes a certificate the Asset Database accepts: with a
// version, its serial number in decimal, and its times in the stored form.
func TestCrtOrgEntryCertificate(t *testing.T) {
	c := crtOrgEntry{CommonName: "www.example.net", SerialNumber: "0aA11", NotBefore: "2026-01-02T00:00:00",
		NotAfter: "2027-01-02T23:59:59", IssuerName: `C=US, O="Example Trust, Inc.", CN=Example CA 1`}.certificate()
	if c.Version != "3" || c.SerialNumber != "43537" || c.SubjectCommonName != "www.example.net" ||
		c.IssuerCommonName != "Example CA 1" || c.NotBefore != "2026-01-02T00:00:00Z" ||
		c.NotAfter != "2027-01-02T23:59:59Z" {
		t.Errorf("certificate = %+v", c)
	}

	// what cannot be read is left out, and the certificate is still stored
	c = crtOrgEntry{CommonName: "www.example.net", SerialNumber: "not hex", NotBefore: "soon"}.certificate()
	if c.Version != "3" || c.SerialNumber != "not hex" || c.NotBefore != "" || c.IssuerCommonName != "" {
		t.Errorf("certificate from an odd entry = %+v", c)
	}
	for dn, want := range map[string]string{
		`CN="Example CA, the First", O=Example Trust`: "Example CA, the First",
		"CN=Example CA 1, O=Example Trust":            "Example CA 1",
		"O=Example Trust":                             "",
	} {
		if got := issuerCommonName(dn); got != want {
			t.Errorf("issuerCommonName(%q) = %q, want %q", dn, got, want)
		}
	}
}
