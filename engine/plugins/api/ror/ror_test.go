// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ror

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

const acmeRecord = `{"id":"https://ror.org/0acme0000","status":"active",
 "names":[{"value":"Acme University","types":["ror_display","label"]},{"value":"AU","types":["acronym"]}],
 "domains":["acme.edu"],
 "links":[{"type":"website","value":"https://www.acme.edu"},{"type":"wikipedia","value":"https://en.wikipedia.example/wiki/Acme"}],
 "external_ids":[{"type":"wikidata","all":["Q100001"],"preferred":null},{"type":"grid","all":["grid.1.0"],"preferred":"grid.1.0"}],
 "relationships":[
  {"type":"parent","label":"Acme University System","id":"https://ror.org/0acmesys0"},
  {"type":"child","label":"Acme Research Institute","id":"https://ror.org/0acmeres0"},
  {"type":"related","label":"Acme Hospital","id":"https://ror.org/0acmehos0"}]}`

func rorSession(t *testing.T, answer string) (*ror, *plugintest.Session) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	sess.Web().Handle("GET api.ror.org/v2/organizations", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query") == "" || !strings.HasPrefix(r.UserAgent(), "OWASP-Amass/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, answer)
	})
	p := NewROR().(*ror)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess
}

func subsidiaries(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, in bool) int {
	t.Helper()
	ctx := context.Background()
	var n int
	if in {
		edges, _ := sess.DB().IncomingEdges(ctx, ent, time.Time{}, "subsidiary")
		n = len(edges)
	} else {
		edges, _ := sess.DB().OutgoingEdges(ctx, ent, time.Time{}, "subsidiary")
		n = len(edges)
	}
	return n
}

// The record known by the organization's name gives its IDs, its websites
// and its parent and child, which are dispatched; a related organization is
// not stored, nor a record the search found by a shared word.
func TestRORStoresTheNamedRecord(t *testing.T) {
	p, sess := rorSession(t, `{"number_of_results":2,"items":[`+
		`{"id":"https://ror.org/0other000","status":"active","names":[{"value":"Example University","types":["ror_display"]}]},`+
		acmeRecord+`]}`)
	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: "Acme University"})
	d := &plugintest.Dispatcher{}
	if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, "ROR-Handler"); err != nil {
		t.Fatal(err)
	}

	if o, err := org.FindOrgByIdentifier(sess, IDIdentifier, "https://ror.org/0acme0000", p.source); err != nil ||
		o == nil || o.ID != orgent.ID {
		t.Errorf("the ROR ID was not stored for the organization: %v", err)
	}
	if o, err := org.FindOrgByIdentifier(sess, "wikidata_qid", "Q100001", p.source); err != nil || o == nil {
		t.Errorf("the Wikidata ID was not stored: %v", err)
	}
	for _, host := range []string{"acme.edu", "www.acme.edu"} {
		ents, err := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 1,
			dbt.ContentFilters{"name": host})
		if err != nil || len(ents) != 1 {
			t.Errorf("the website host %s was not stored: %v", host, err)
		}
	}
	if subsidiaries(t, sess, orgent, true) != 1 || subsidiaries(t, sess, orgent, false) != 1 {
		t.Error("the parent and the child were not stored as subsidiary relations")
	}
	if o, _ := org.FindOrgByIdentifier(sess, IDIdentifier, "https://ror.org/0acmehos0", p.source); o != nil {
		t.Error("a related organization was stored")
	}
	if len(d.Events()) < 2 {
		t.Errorf("dispatched %d events, want the parent and the child", len(d.Events()))
	}

	// checked within the TTL: ROR is not asked again
	before := len(sess.Web().Requests())
	_ = p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, "ROR-Handler")
	if len(sess.Web().Requests()) != before {
		t.Error("ROR was asked again within the TTL")
	}
}

// A record the search found that is known by none of the organization's
// names is not stored.
func TestRORSkipsARecordOfAnotherName(t *testing.T) {
	p, sess := rorSession(t, `{"items":[`+acmeRecord+`]}`)
	orgent := sess.Asset(t, &oamorg.Organization{ID: "example:test", Name: "Example College"})
	if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: &plugintest.Dispatcher{}},
		"ROR-Handler"); err != nil {
		t.Fatal(err)
	}
	if o, _ := org.FindOrgByIdentifier(sess, IDIdentifier, "https://ror.org/0acme0000", p.source); o != nil {
		t.Error("a record of another name was stored")
	}
}

func TestNamedRecord(t *testing.T) {
	key := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	two := `{"items":[{"id":"https://ror.org/1","names":[{"value":"Acme University","types":["label"]}]},` +
		`{"id":"https://ror.org/2","names":[{"value":"Acme University","types":["alias"]}]}]}`
	if _, ok := namedRecord([]byte(two), key, "Acme University"); ok {
		t.Error("two records of the name gave one")
	}
	acronym := `{"items":[{"id":"https://ror.org/1","names":[{"value":"AU","types":["acronym"]}]}]}`
	if _, ok := namedRecord([]byte(acronym), key, "AU"); ok {
		t.Error("an acronym named a record")
	}
	inactive := `{"items":[{"id":"https://ror.org/1","status":"inactive","names":[{"value":"Acme University","types":["label"]}]}]}`
	if _, ok := namedRecord([]byte(inactive), key, "Acme University"); ok {
		t.Error("an inactive record was taken")
	}

	var r record
	r.Links = []recordLink{{Type: "website", Value: "https://www.acme.edu"}, {Type: "wikipedia", Value: "https://x"}}
	r.Domains = []string{"acme.edu", "bad/value"}
	if got := r.Websites(); len(got) != 2 || got[1] != "https://acme.edu/" {
		t.Errorf("websites = %v", got)
	}
}
