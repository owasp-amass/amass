// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	"golang.org/x/time/rate"
)

// appStore reads Apple's App Store for an iOS app a domain declares in its
// apple-app-site-association file: the app's name, developer, developer
// site and current version. It stores the app as a Product, joined to the
// app ID Identifier it was found by (Product --id--> Identifier), with its
// developer as its manufacturer, the developer's site as its website and the
// current version as a release (semantics app_store.json).
type appStore struct {
	name    string
	log     *slog.Logger
	rlimit  *rate.Limiter
	source  *et.Source
	catalog semantics.AppStore
}

// appleAppIDParts splits an app ID into its team ID and bundle ID.
var appleAppIDParts = regexp.MustCompile(`^([A-Z0-9]{10})\.([A-Za-z0-9][A-Za-z0-9.\-]*)$`)

func NewAppStore() et.Plugin {
	c := semantics.AppStoreCatalog()
	return &appStore{
		name:    "Apple-App-Store",
		rlimit:  rate.NewLimiter(rate.Every(time.Duration(c.RequestSeconds)*time.Second), 1),
		source:  &et.Source{Name: "Apple-App-Store", Confidence: 90},
		catalog: c,
	}
}

func (a *appStore) Name() string { return a.name }

func (a *appStore) Start(r et.Registry) error {
	a.log = r.Log().WithGroup("plugin").With("name", a.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       a,
		Name:         a.name + "-Handler",
		Position:     45,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Product)},
		EventType:    oam.Identifier,
		Callback:     a.check,
	}); err != nil {
		return err
	}

	a.log.Info("Plugin started")
	return nil
}

func (a *appStore) Stop() { a.log.Info("Plugin stopped") }

func (a *appStore) check(e *et.Event) error {
	ident, ok := e.Entity.Asset.(*oamgen.Identifier)
	if !ok {
		return errors.New("failed to extract the Identifier asset")
	}
	if ident.Type != fingerprint.AppleApp {
		return nil
	}
	m := appleAppIDParts.FindStringSubmatch(ident.ID)
	if m == nil {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Identifier), string(oam.Product), a.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, a.source, since) {
		return nil
	}

	group := slog.Group("plugin", "name", a.name, "handler", a.name+"-Handler")
	app, asked, answered := a.lookup(e, m[2])
	if answered {
		support.MarkAssetMonitored(e.Session, e.Entity, a.source)
	}
	if app == nil {
		if answered {
			e.Session.Log().Info("app not listed in the App Store", "app_id", ident.ID, "storefronts", asked, group)
		}
		return nil
	}

	a.store(e, app)
	e.Session.Log().Info("app found in the App Store", "app_id", ident.ID, "app", app.TrackName,
		"developer", app.SellerName, "version", app.Version, group)
	return nil
}

// lookup asks each storefront of the catalog in turn for the bundle ID, and
// returns the app the first one lists, how many storefronts were asked, and
// whether any answered at all. A storefront that gives no answer, or one that
// cannot be read, is passed over.
func (a *appStore) lookup(e *et.Event, bundleID string) (*storeApp, int, bool) {
	asked, answered := 0, false
	for _, country := range a.catalog.Countries {
		asked++
		body, err := support.FetchBody(e, a.catalog.LookupURL(bundleID, country), a.rlimit, 0)
		if err != nil {
			continue
		}
		app, err := parseAppStore(body, bundleID)
		if err != nil {
			e.Session.Log().Warn("App Store answer not understood", "bundle_id", bundleID, "error", err,
				slog.Group("plugin", "name", a.name, "handler", a.name+"-Handler"))
			continue
		}
		answered = true
		if app != nil {
			return app, asked, true
		}
	}
	return nil, asked, answered
}

// store records the app as a Product joined to its app ID, its developer as
// the manufacturer, the developer's site as its website and its current
// version as a release.
func (a *appStore) store(e *et.Event, app *storeApp) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	sess := e.Session

	ident := e.Entity.Asset.(*oamgen.Identifier)
	prod, err := support.CreateAsset(ctx, sess, &oamplat.Product{ID: ident.UniqueID, Name: app.TrackName,
		Type: a.catalog.ProductType, Category: app.PrimaryGenreName}, a.source)
	if err != nil || prod == nil {
		return
	}
	support.Link(ctx, sess, prod, "id", e.Entity, a.source)

	if app.SellerName != "" {
		_, _ = org.CreateOrgAsset(sess, prod, &oamgen.SimpleRelation{Name: "manufacturer"},
			&oamorg.Organization{Name: app.SellerName}, a.source)
	}
	if app.Version != "" {
		if rel, err := support.CreateAsset(ctx, sess, &oamplat.ProductRelease{Name: app.TrackName + " " + app.Version,
			ReleaseDate: app.CurrentVersionReleaseDate}, a.source); err == nil && rel != nil {
			support.Link(ctx, sess, prod, "release", rel, a.source)
		}
	}
	if u := support.RawURLToOAM(app.SellerURL); u != nil && strings.EqualFold(u.Scheme, "https") {
		if ent, err := support.CreateAsset(ctx, sess, u, a.source); err == nil && ent != nil &&
			support.Link(ctx, sess, prod, "website", ent, a.source) != nil {
			_ = e.Dispatcher.DispatchEvent(&et.Event{Name: u.Raw, Entity: ent, Session: sess})
		}
	}
}

// storeApp is what Amass reads of an app in a lookup's answer.
type storeApp struct {
	WrapperType               string `json:"wrapperType"`
	BundleID                  string `json:"bundleId"`
	TrackName                 string `json:"trackName"`
	SellerName                string `json:"sellerName"`
	SellerURL                 string `json:"sellerUrl"`
	Version                   string `json:"version"`
	CurrentVersionReleaseDate string `json:"currentVersionReleaseDate"`
	PrimaryGenreName          string `json:"primaryGenreName"`
}

// parseAppStore reads a lookup's answer and returns the app whose bundle ID
// is the one asked for, or nil when the storefront lists none. An answer
// without a results list is not one, and is an error.
func parseAppStore(data []byte, bundleID string) (*storeApp, error) {
	var doc struct {
		Results *[]storeApp `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Results == nil {
		return nil, errors.New("the answer lists no results")
	}
	for _, r := range *doc.Results {
		if r.WrapperType == "software" && strings.EqualFold(r.BundleID, bundleID) && strings.TrimSpace(r.TrackName) != "" {
			r.TrackName = strings.TrimSpace(r.TrackName)
			r.SellerName = strings.TrimSpace(r.SellerName)
			return &r, nil
		}
	}
	return nil, nil
}
