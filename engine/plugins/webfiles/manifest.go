// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// PropManifestName on a web app manifest's URL is the app name it gives.
const PropManifestName = "manifest_name"

// manifest records a host's web app manifest: the one its stored home page
// links, else the first of the catalog's paths that answers. Its name is kept
// on the file's URL, and each related application on Google Play is an
// android_app fingerprint on it.
type manifest struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.ManifestFiles
}

// NewManifest returns the plugin that reads web app manifests.
func NewManifest() et.Plugin {
	return &manifest{
		name:   "Web-App-Manifest",
		source: &et.Source{Name: "Web-App-Manifest", Confidence: 90},
	}
}

func (m *manifest) Name() string { return m.name }

func (m *manifest) Start(r et.Registry) error {
	m.log = r.Log().WithGroup("plugin").With("name", m.name)
	m.catalog = semantics.WebFilesCatalog().Manifest

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       m,
		Name:         m.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.Identifier)},
		EventType:    oam.Service,
		Callback:     m.check,
	}); err != nil {
		return err
	}

	m.log.Info("Plugin started")
	return nil
}

func (m *manifest) Stop() { m.log.Info("Plugin stopped") }

func (m *manifest) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.URL, m.source, m.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, m.source)
	defer ck.Done()

	origin := "https://" + host
	var candidates []string
	if serv, ok := e.Entity.Asset.(*oamplat.Service); ok {
		if link := manifestLink(origin, serv.Output); link != "" {
			candidates = append(candidates, link)
		}
	}
	for _, p := range m.catalog.Paths {
		if raw := origin + p; len(candidates) == 0 || candidates[0] != raw {
			candidates = append(candidates, raw)
		}
	}

	for _, raw := range candidates {
		body, err := support.ProbeBody(e, host, raw, m.catalog.MaxBytes)
		ck.Saw(err)
		if err != nil {
			continue
		}
		if f, ok := parseManifest(body, m.catalog.MaxApps); ok {
			m.store(e, host, raw, f)
			return nil
		}
	}
	return nil
}

// store records the manifest's URL, joined to its host, with its name and
// the Google Play apps it relates.
func (m *manifest) store(e *et.Event, host, raw string, f manifestFile) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	ent := support.StoreHostFile(ctx, e.Session, raw, host, m.source)
	if ent != nil {
		support.AddProperty(ctx, e.Session, ent, PropManifestName, f.name, m.source)
	}
	cancel()
	if ent == nil {
		return
	}
	for _, app := range f.apps {
		support.StoreFingerprint(e, ent, m.source, fingerprint.AndroidApp, app)
	}
}

var manifestLinkTag = regexp.MustCompile(`(?is)<link\b[^>]*>`)
var linkAttr = regexp.MustCompile(`(?is)\b(rel|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

// manifestLink returns the absolute URL of the manifest a page links
// (<link rel="manifest" href="...">) when it is on the page's origin, or "".
func manifestLink(origin, page string) string {
	base, err := url.Parse(origin + "/")
	if err != nil {
		return ""
	}
	for _, tag := range manifestLinkTag.FindAllString(page, -1) {
		var rel, href string
		for _, a := range linkAttr.FindAllStringSubmatch(tag, -1) {
			v := a[2] + a[3] + a[4]
			switch strings.ToLower(a[1]) {
			case "rel":
				rel = strings.ToLower(v)
			case "href":
				href = strings.TrimSpace(v)
			}
		}
		if href == "" || !strings.Contains(" "+rel+" ", " manifest ") {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		if u := base.ResolveReference(ref); u.Scheme == base.Scheme && strings.EqualFold(u.Host, base.Host) {
			return u.String()
		}
	}
	return ""
}

// manifestFile is what a web app manifest names: the app's name and the
// package names of its related applications on Google Play.
type manifestFile struct {
	name string
	apps []string
}

// parseManifest reads a web app manifest (W3C Web Application Manifest): a
// JSON object that names the app (name, short_name) or how it starts
// (start_url, icons). It reports false for anything else.
func parseManifest(body []byte, maxApps int) (manifestFile, bool) {
	var f struct {
		Name      string `json:"name"`
		ShortName string `json:"short_name"`
		StartURL  string `json:"start_url"`
		Icons     []any  `json:"icons"`
		Related   []struct {
			Platform string `json:"platform"`
			ID       string `json:"id"`
		} `json:"related_applications"`
	}
	if err := json.Unmarshal(body, &f); err != nil {
		return manifestFile{}, false
	}
	if f.Name == "" && f.ShortName == "" && f.StartURL == "" && len(f.Icons) == 0 {
		return manifestFile{}, false
	}

	out := manifestFile{name: strings.TrimSpace(f.Name)}
	if out.name == "" {
		out.name = strings.TrimSpace(f.ShortName)
	}
	seen := map[string]bool{}
	for _, r := range f.Related {
		id := strings.TrimSpace(r.ID)
		if strings.EqualFold(r.Platform, "play") && androidPackage.MatchString(id) && !seen[id] &&
			len(out.apps) < maxApps {
			seen[id] = true
			out.apps = append(out.apps, id)
		}
	}
	return out, true
}
