// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
	"golang.org/x/time/rate"
)

// appStoreAnswer is a lookup's answer in the shape the service gives one,
// trimmed to a few of its fields.
const appStoreAnswer = `{"resultCount": 1, "results": [{"wrapperType": "software", "kind": "software",
 "trackId": 1234567890, "trackName": " Example Mobile ", "bundleId": "com.example.app",
 "sellerName": "Example Corp", "sellerUrl": "https://www.example.com/mobile",
 "artistName": "Example", "artistId": 1000000001, "version": "4.2.1",
 "currentVersionReleaseDate": "2026-12-13T17:27:36Z", "releaseDate": "2019-09-11T07:23:19Z",
 "primaryGenreName": "Productivity", "trackViewUrl": "https://apps.apple.com/us/app/example/id1234567890"}]}`

// appStoreNone is the answer for a bundle ID no storefront lists.
const appStoreNone = `{"resultCount": 0, "results": []}`

func TestParseAppStore(t *testing.T) {
	app, err := parseAppStore([]byte(appStoreAnswer), "COM.example.app")
	if err != nil || app == nil {
		t.Fatalf("app %v, %v", app, err)
	}
	if app.TrackName != "Example Mobile" || app.SellerName != "Example Corp" || app.Version != "4.2.1" ||
		app.SellerURL != "https://www.example.com/mobile" || app.PrimaryGenreName != "Productivity" ||
		app.CurrentVersionReleaseDate != "2026-12-13T17:27:36Z" {
		t.Errorf("read %+v", app)
	}

	// an app of another bundle ID, and none at all, are no app
	for _, body := range []string{appStoreAnswer, appStoreNone} {
		if app, err := parseAppStore([]byte(body), "com.example.other"); err != nil || app != nil {
			t.Errorf("%.40s: %v, %v", body, app, err)
		}
	}
	// what is no answer
	for _, bad := range []string{`{"errorMessage": "Invalid value(s) for key(s)"}`, `<html>busy</html>`, ``} {
		if _, err := parseAppStore([]byte(bad), "com.example.app"); err == nil {
			t.Errorf("%q was read as an answer", bad)
		}
	}
}

func TestAppStoreCatalog(t *testing.T) {
	c := semantics.AppStoreCatalog()
	got := c.LookupURL("com.example.app", "us")
	if got != "https://itunes.apple.com/lookup?bundleId=com.example.app&country=us" {
		t.Errorf("asked at %s", got)
	}
	if c.RequestSeconds < 3 || len(c.Countries) == 0 || len(c.Sources) == 0 {
		t.Errorf("the catalog is incomplete or asks faster than Apple allows: %+v", c)
	}
}

// out returns the assets the entity is joined to by a relation.
func appStoreOut(t *testing.T, sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	if err != nil {
		// no edges is an error to the database
		return nil
	}
	var out []*dbt.Entity
	for _, edge := range edges {
		if to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil {
			out = append(out, to)
		}
	}
	return out
}

// An Apple app ID is looked up by its bundle ID, storefront by storefront,
// and the app stored as a Product joined to the app ID, with its developer,
// site and current version; it is asked about once within the TTL, and an
// identifier of another kind is not asked about.
func TestAppStoreStoresTheApp(t *testing.T) {
	sess := apiSession(t)
	var asked []string
	sess.Web().Handle("GET itunes.apple.com/lookup", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("bundleId")+" "+q.Get("country"))
		if q.Get("country") == "gb" {
			_, _ = w.Write([]byte(appStoreAnswer))
			return
		}
		_, _ = w.Write([]byte(appStoreNone))
	})

	a := NewAppStore().(*appStore)
	a.rlimit = rate.NewLimiter(rate.Inf, 1)
	a.catalog.Countries = []string{"us", "gb", "de"}
	d := &plugintest.Dispatcher{}
	event := func(kind, value string) *et.Event {
		id := sess.Asset(t, &oamgen.Identifier{UniqueID: kind + ":" + value, ID: value, Type: kind})
		return &et.Event{Entity: id, Session: sess, Dispatcher: d}
	}

	// not an Apple app, or not an app ID: nothing is asked
	for _, e := range []*et.Event{event(fingerprint.AppleTeam, "ABCDE12345"), event(fingerprint.AppleApp, "com.example.app")} {
		if err := a.check(e); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("asked %v", asked)
	}

	e := event(fingerprint.AppleApp, "ABCDE12345.com.example.app")
	for range 2 {
		if err := a.check(e); err != nil {
			t.Fatal(err)
		}
	}
	// the storefronts in order, until one lists it, and once within the TTL
	if !slices.Equal(asked, []string{"com.example.app us", "com.example.app gb"}) {
		t.Errorf("asked %v", asked)
	}

	var prods []*dbt.Entity
	in, err := sess.DB().IncomingEdges(context.Background(), e.Entity, time.Time{}, "id")
	if err != nil || len(in) != 1 {
		t.Fatalf("the app ID is the id of %d assets (%v)", len(in), err)
	}
	p, err := sess.DB().FindEntityById(context.Background(), in[0].FromEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	prods = append(prods, p)
	prod, ok := prods[0].Asset.(*oamplat.Product)
	if !ok || prod.ID != "apple_app:ABCDE12345.com.example.app" || prod.Name != "Example Mobile" ||
		prod.Type != "mobile_app" || prod.Category != "Productivity" {
		t.Fatalf("the product is %+v", prods[0].Asset)
	}

	var maker []string
	for _, o := range appStoreOut(t, sess, prods[0], "manufacturer") {
		maker = append(maker, o.Asset.(*oamorg.Organization).Name)
	}
	var releases []string
	for _, r := range appStoreOut(t, sess, prods[0], "release") {
		pr := r.Asset.(*oamplat.ProductRelease)
		releases = append(releases, pr.Name+" "+pr.ReleaseDate)
	}
	var sites []string
	for _, u := range appStoreOut(t, sess, prods[0], "website") {
		sites = append(sites, u.Asset.(*oamurl.URL).Raw)
	}
	// the shared Organization path stores the name's key; the name as the
	// store gives it is a claim on the organization
	if !slices.Equal(maker, []string{semantics.OrgNameKey("Example Corp")}) ||
		!slices.Equal(releases, []string{"Example Mobile 4.2.1 2026-12-13T17:27:36Z"}) ||
		!slices.Equal(sites, []string{"https://www.example.com/mobile"}) {
		t.Errorf("manufacturer %v, releases %v, website %v", maker, releases, sites)
	}
	if got := d.Names(); !slices.Equal(got, []string{"https://www.example.com/mobile"}) {
		t.Errorf("dispatched %v", got)
	}
	if !support.AssetMonitoredWithinTTL(sess, e.Entity, a.source, time.Now().Add(-time.Minute)) {
		t.Error("the app ID was not marked as asked about")
	}
}

// An app no storefront lists stores nothing and is not asked about again
// within the TTL; one no storefront answered for is asked about again.
func TestAppStoreUnlistedAndUnanswered(t *testing.T) {
	sess := apiSession(t)
	var asked []string
	sess.Web().Handle("GET itunes.apple.com/lookup", func(w http.ResponseWriter, r *http.Request) {
		bundle := r.URL.Query().Get("bundleId")
		asked = append(asked, bundle)
		if strings.HasSuffix(bundle, ".busy") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(appStoreNone))
	})

	a := NewAppStore().(*appStore)
	a.rlimit = rate.NewLimiter(rate.Inf, 1)
	d := &plugintest.Dispatcher{}
	for _, value := range []string{"ABCDE12345.com.example.none", "ABCDE12345.com.example.busy"} {
		id := sess.Asset(t, &oamgen.Identifier{UniqueID: fingerprint.AppleApp + ":" + value, ID: value,
			Type: fingerprint.AppleApp})
		e := &et.Event{Entity: id, Session: sess, Dispatcher: d}
		for range 2 {
			if err := a.check(e); err != nil {
				t.Fatal(err)
			}
		}
		if in, _ := sess.DB().IncomingEdges(context.Background(), id, time.Time{}, "id"); len(in) != 0 {
			t.Errorf("%s: a product was stored", value)
		}
	}
	if want := []string{"com.example.none", "com.example.busy", "com.example.busy"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
	if len(d.Names()) != 0 {
		t.Errorf("dispatched %v", d.Names())
	}
}
