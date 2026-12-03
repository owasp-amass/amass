// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wikidata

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

// A refused search is logged with its status, and the organization is asked
// about again; an answered one is logged with what it held, stored, and not
// made again. Every request names Amass as its User-Agent, as Wikimedia
// asks of a script.
func TestOfficialWebsiteSearchOutcomes(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var logs bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))

	var refused atomic.Bool
	refused.Store(true)
	var agents []string
	sess.Web().Handle("www.wikidata.org/", func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		switch {
		case refused.Load():
			w.WriteHeader(http.StatusTooManyRequests)
		case strings.HasPrefix(r.URL.Path, "/w/api.php"):
			_, _ = io.WriteString(w, `{"search":[{"id":"Q100001","label":"Example Widgets"}],"success":1}`)
		default:
			_, _ = io.WriteString(w, `{"entities":{"Q100001":{"claims":{"P856":[
			  {"mainsnak":{"datavalue":{"value":"https://www.example.net/","type":"string"}}}
			]}}}}`)
		}
	})

	w := NewWikidata().(*wikidata)
	w.rlimit = rate.NewLimiter(rate.Inf, 1)
	h := &websiteHandler{name: w.name + "-Website-Handler", plugin: w}
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Example Widgets"})
	e := &et.Event{Session: sess, Entity: org}
	check := func() {
		t.Helper()
		if err := h.check(e); err != nil {
			t.Fatal(err)
		}
	}

	check()
	if out := logs.String(); !strings.Contains(out, "official website search failed") ||
		!strings.Contains(out, "status 429") {
		t.Fatalf("the refusal was not logged with its status:\n%s", out)
	}

	refused.Store(false)
	check()
	if out := logs.String(); !strings.Contains(out, "official website search answered") ||
		!strings.Contains(out, "websites=1") {
		t.Fatalf("the answer was not logged with its count:\n%s", out)
	}
	ents, err := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 1,
		dbt.ContentFilters{"name": "www.example.net"})
	if err != nil || len(ents) != 1 {
		t.Errorf("the official website's host was not stored: %v", err)
	}

	check()
	if len(agents) != 3 {
		t.Errorf("requests = %v, want the refused search, then a search and an entity", sess.Web().Requests())
	}
	for _, a := range agents {
		if !strings.HasPrefix(a, "OWASP-Amass/") || !strings.Contains(a, "https://") {
			t.Errorf("User-Agent = %q, want one that names Amass and where to find it", a)
		}
	}
}
