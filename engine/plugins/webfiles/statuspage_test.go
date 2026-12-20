// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

const statusPageComponents = "GET status.example.com/api/v2/components.json"

// statusPageEvent returns the event for the web service of status.example.com,
// whose stored CNAME names the Statuspage page target when target is not "".
func statusPageEvent(t *testing.T, target string) (*plugintest.Session, *et.Event, *statusPage) {
	t.Helper()

	sess, _, e := webEvent(t, "status.example.com")
	if target != "" {
		host := sess.Asset(t, &oamdns.FQDN{Name: "status.example.com"})
		to := sess.Asset(t, &oamdns.FQDN{Name: target})
		if _, err := support.Relate(context.Background(), sess, host, &oamdns.BasicDNSRelation{
			Name: "dns_record", Header: oamdns.RRHeader{RRType: 5, Class: 1, TTL: 300},
		}, to, &et.Source{Name: "DNS", Confidence: 100}); err != nil {
			t.Fatal(err)
		}
	}
	s := NewStatusPage().(*statusPage)
	s.log, s.catalog = quiet, semantics.WebFilesCatalog().StatusPage
	return sess, e, s
}

// A host whose CNAME names a Statuspage page keeps the page's component
// names on its home page's URL, and no vendor is drawn from them.
func TestStatusPage(t *testing.T) {
	sess, e, s := statusPageEvent(t, "abcd1234efgh.stspg-customer.com")
	long := strings.Repeat("x", s.catalog.MaxNameLength+1)
	sess.Web().Reply(statusPageComponents, http.StatusOK, `{"page":{"id":"abcd1234efgh","name":"Example"},
		"components":[{"name":"Sign-in","group":true},{"name":"API"},{"name":"  Web   App "},
		{"name":"web app"},{"name":""},{"name":"`+long+`"}]}`)

	if err := s.check(e); err != nil {
		t.Fatal(err)
	}

	page := hostFile(t, sess, "https://status.example.com/")
	tags, err := sess.DB().FindEntityTags(context.Background(), page, time.Time{}, PropStatusComponent)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tag := range tags {
		got = append(got, tag.Property.Value())
	}
	sort.Strings(got)
	if want := []string{"API", "Sign-in", "Web App"}; !slices.Equal(got, want) {
		t.Errorf("components = %v, want %v", got, want)
	}

	edges, _ := sess.DB().OutgoingEdges(context.Background(), page, time.Time{})
	for _, edge := range edges {
		if edge.Relation.Label() != "domain" {
			t.Errorf("the status page's URL gained a %s relation", edge.Relation.Label())
		}
	}
}

// A host without a Statuspage CNAME is not asked for the list, and a list
// whose page is not the one the CNAME names stores nothing.
func TestStatusPageNeedsItsOwnPage(t *testing.T) {
	sess, e, s := statusPageEvent(t, "")
	if err := s.check(e); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(sess.Web().Requests(), statusPageComponents) {
		t.Error("a host without a Statuspage CNAME was asked for the components list")
	}

	sess, e, s = statusPageEvent(t, "abcd1234efgh.stspg-customer.com")
	sess.Web().Reply(statusPageComponents, http.StatusOK,
		`{"page":{"id":"zzzz9999zzzz"},"components":[{"name":"API"}]}`)
	if err := s.check(e); err != nil {
		t.Fatal(err)
	}
	ents, _ := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0,
		dbt.ContentFilters{"url": "https://status.example.com/"})
	if len(ents) != 0 {
		t.Error("another page's components list was stored")
	}
}

func TestStatusComponents(t *testing.T) {
	c := semantics.WebFilesCatalog().StatusPage
	c.MaxComponents = 2
	names, ok := statusComponents([]byte(`{"page":{"id":"ABCD1234EFGH"},
		"components":[{"name":"One"},{"name":"Two"},{"name":"Three"}]}`), "abcd1234efgh", c)
	if !ok || !slices.Equal(names, []string{"One", "Two"}) {
		t.Errorf("names = %v, %v", names, ok)
	}
	for _, body := range []string{`not json`, `{"components":[{"name":"One"}]}`} {
		if _, ok := statusComponents([]byte(body), "abcd1234efgh", c); ok {
			t.Errorf("%q was read as the page's list", body)
		}
	}
}
