// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
)

// appAssociation records the mobile apps a host declares in its Digital
// Asset Links file and its apple-app-site-association file, each app (and
// its Android signing certificate or Apple team ID) as a fingerprint
// Identifier on the file's URL, so domains declaring the same app, or apps of
// the same developer account, are one hop apart. The sites a Digital Asset
// Links file lets share the host's saved sign-ins are joined to its URL
// (URL --shares_credentials--> FQDN).
type appAssociation struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.AppAssociationFiles
}

// NewAppAssociation returns the plugin that reads app-association files.
func NewAppAssociation() et.Plugin {
	return &appAssociation{
		name:   "App-Association",
		source: &et.Source{Name: "App-Association", Confidence: 90},
	}
}

func (a *appAssociation) Name() string { return a.name }

func (a *appAssociation) Start(r et.Registry) error {
	a.log = r.Log().WithGroup("plugin").With("name", a.name)
	a.catalog = semantics.WebFilesCatalog().AppAssociation

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       a,
		Name:         a.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.Identifier), string(oam.FQDN)},
		EventType:    oam.Service,
		Callback:     a.check,
	}); err != nil {
		return err
	}

	a.log.Info("Plugin started")
	return nil
}

func (a *appAssociation) Stop() { a.log.Info("Plugin stopped") }

func (a *appAssociation) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.Identifier, a.source, a.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, a.source)
	defer ck.Done()

	a.read(e, ck, host, a.catalog.AndroidPaths, parseAssetLinks)
	a.read(e, ck, host, a.catalog.ApplePaths, parseAppleAssociation)
	return nil
}

// appFile is what an app-association file declares: its apps, as
// fingerprints, and the sites it lets share the host's saved sign-ins.
type appFile struct {
	fps   []fingerprint.Fingerprint
	sites []string
}

// read stores what the first of paths that declares anything declares.
func (a *appAssociation) read(e *et.Event, ck *support.WebCheck, host string, paths []string,
	parse func([]byte, int) appFile) {
	for _, p := range paths {
		raw := "https://" + host + p
		body, err := support.ProbeBody(e, host, raw, a.catalog.MaxBytes)
		ck.Saw(err)
		if err != nil {
			continue
		}
		f := parse(body, a.catalog.MaxApps)
		f.sites = slices.DeleteFunc(f.sites, func(s string) bool { return s == host })
		if len(f.fps) == 0 && len(f.sites) == 0 {
			continue
		}

		ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
		defer cancel()
		ent := support.StoreHostFile(ctx, e.Session, raw, host, a.source)
		if ent == nil {
			return
		}
		for _, fp := range f.fps {
			id := support.StoreFingerprintEntity(e, ent, a.source, fp.Name, fp.Value)
			// an Apple app is sent on, for the App Store to be asked about it
			if id != nil && fp.Name == fingerprint.AppleApp {
				_ = e.Dispatcher.DispatchEvent(&et.Event{Name: fp.Name + ":" + fp.Value, Entity: id, Session: e.Session})
			}
		}
		linkHosts(ctx, e, ent, "shares_credentials", f.sites, a.source)
		e.Session.Log().Info("app association stored", "url", raw, "fingerprints", len(f.fps),
			"sign_in_sites", len(f.sites), slog.Group("plugin", "name", a.name, "handler", a.name+"-Handler"))
		return
	}
}

var (
	androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	certSHA256     = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)
	appleAppID     = regexp.MustCompile(`^([A-Z0-9]{10})\.[A-Za-z0-9][A-Za-z0-9.\-]*$`)
)

// getLoginCreds is the Digital Asset Links relation that lets the target
// use the source's saved sign-in credentials.
const getLoginCreds = "delegate_permission/common.get_login_creds"

type assetStatement struct {
	Relation []string `json:"relation"`
	Target   struct {
		Namespace   string   `json:"namespace"`
		Site        string   `json:"site"`
		PackageName string   `json:"package_name"`
		Certs       []string `json:"sha256_cert_fingerprints"`
	} `json:"target"`
}

// parseAssetLinks reads a Digital Asset Links file: a JSON list of
// statements whose android_app targets name a package and the SHA-256
// fingerprints of its signing certificates, and whose web targets granted
// get_login_creds name a site ("https://host[:port]") that may use the
// host's saved sign-ins. Sites are capped like apps.
func parseAssetLinks(body []byte, maxApps int) appFile {
	var stmts []assetStatement
	if err := json.Unmarshal(body, &stmts); err != nil {
		return appFile{}
	}
	var sites []string
	fs := &fpSet{max: maxApps, seen: map[string]bool{}}
	for _, s := range stmts {
		t := s.Target
		if t.Namespace == "web" && slices.Contains(s.Relation, getLoginCreds) {
			if h := policyDomain(t.Site); h != "" && !slices.Contains(sites, h) && len(sites) < maxApps {
				sites = append(sites, h)
			}
			continue
		}
		pkg := strings.TrimSpace(t.PackageName)
		if t.Namespace != "android_app" || !androidPackage.MatchString(pkg) {
			continue
		}
		if !fs.add(fingerprint.AndroidApp, pkg) {
			continue
		}
		for _, c := range t.Certs {
			if c = strings.ToUpper(strings.TrimSpace(c)); certSHA256.MatchString(c) {
				fs.add(fingerprint.AndroidCert, c)
			}
		}
	}
	return appFile{fps: fs.out, sites: sites}
}

type appleDetail struct {
	AppID  string   `json:"appID"`
	AppIDs []string `json:"appIDs"`
}

type appleApps struct {
	Apps []string `json:"apps"`
}

type appleAssociation struct {
	Applinks *struct {
		Details []appleDetail `json:"details"`
	} `json:"applinks"`
	Webcredentials       *appleApps `json:"webcredentials"`
	Appclips             *appleApps `json:"appclips"`
	Activitycontinuation *appleApps `json:"activitycontinuation"`
}

// parseAppleAssociation reads an apple-app-site-association file: the app
// IDs ("<team ID>.<bundle ID>") its applinks details, webcredentials,
// appclips and activitycontinuation sections name.
func parseAppleAssociation(body []byte, maxApps int) appFile {
	var f appleAssociation
	if err := json.Unmarshal(body, &f); err != nil {
		return appFile{}
	}
	var ids []string
	if f.Applinks != nil {
		for _, d := range f.Applinks.Details {
			ids = append(append(ids, d.AppID), d.AppIDs...)
		}
	}
	for _, s := range []*appleApps{f.Webcredentials, f.Appclips, f.Activitycontinuation} {
		if s != nil {
			ids = append(ids, s.Apps...)
		}
	}

	fs := &fpSet{max: maxApps, seen: map[string]bool{}}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		m := appleAppID.FindStringSubmatch(id)
		if m == nil {
			continue
		}
		if fs.add(fingerprint.AppleApp, id) {
			fs.add(fingerprint.AppleTeam, m[1])
		}
	}
	return appFile{fps: fs.out}
}

// fpSet collects fingerprints once each, up to max apps. add reports whether
// the value is in the set, so an app over the cap brings in no certificate
// or team.
type fpSet struct {
	max  int
	apps int
	seen map[string]bool
	out  []fingerprint.Fingerprint
}

func (s *fpSet) add(name, value string) bool {
	key := name + ":" + value
	if s.seen[key] {
		return true
	}
	isApp := name == fingerprint.AndroidApp || name == fingerprint.AppleApp
	if isApp && s.apps >= s.max {
		return false
	}
	if isApp {
		s.apps++
	}
	s.seen[key] = true
	s.out = append(s.out, fingerprint.Fingerprint{Name: name, Value: value})
	return true
}
