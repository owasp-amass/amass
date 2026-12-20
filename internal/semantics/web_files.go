// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"sync"
)

//go:embed web_files.json
var webFilesJSON []byte

// WebFiles is how the crawler, app-association and cross-domain policy files
// of a live web host are read. Loaded from web_files.json; see that file's
// _about.
type WebFiles struct {
	License        string              `json:"_license"`
	About          string              `json:"_about"`
	Robots         RobotsFile          `json:"robots"`
	Sitemaps       SitemapFiles        `json:"sitemaps"`
	AppAssociation AppAssociationFiles `json:"app_association"`
	Manifest       ManifestFiles       `json:"manifest"`
	Matrix         MatrixFiles         `json:"matrix"`
	NodeInfo       NodeInfoFiles       `json:"nodeinfo"`
	Humans         HumansFiles         `json:"humans"`
	CrossDomain    CrossDomainFiles    `json:"cross_domain"`
	StatusPage     StatusPageFiles     `json:"statuspage"`
}

// RobotsFile is the robots.txt section of web_files.json.
type RobotsFile struct {
	Path          string `json:"path"`
	MaxBytes      int    `json:"max_bytes"`
	MaxDisallowed int    `json:"max_disallowed"`
	Source        string `json:"source"`
}

// SitemapFiles is the sitemaps section of web_files.json.
type SitemapFiles struct {
	DefaultPath string `json:"default_path"`
	MaxBytes    int    `json:"max_bytes"`
	MaxSitemaps int    `json:"max_sitemaps"`
	MaxChildren int    `json:"max_children"`
	MaxPages    int    `json:"max_pages"`
	// SkipExtensions are the lowercase path extensions of sitemap entries
	// that are not pages.
	SkipExtensions []string `json:"skip_extensions"`
	Source         string   `json:"source"`
}

// SkipsPage reports whether a sitemap entry's URL path names a static file
// (SkipExtensions) rather than a page.
func (s SitemapFiles) SkipsPage(urlPath string) bool {
	ext := strings.ToLower(path.Ext(urlPath))
	return ext != "" && slices.Contains(s.SkipExtensions, ext)
}

// AppAssociationFiles is the app_association section of web_files.json.
type AppAssociationFiles struct {
	AndroidPaths  []string `json:"android_paths"`
	ApplePaths    []string `json:"apple_paths"`
	MaxBytes      int      `json:"max_bytes"`
	MaxApps       int      `json:"max_apps"`
	AndroidSource string   `json:"android_source"`
	AppleSource   string   `json:"apple_source"`
}

// ManifestFiles is the manifest section of web_files.json.
type ManifestFiles struct {
	Paths    []string `json:"paths"`
	MaxBytes int      `json:"max_bytes"`
	MaxApps  int      `json:"max_apps"`
	Source   string   `json:"source"`
}

// MatrixFiles is the matrix section of web_files.json.
type MatrixFiles struct {
	ServerPath string   `json:"server_path"`
	ClientPath string   `json:"client_path"`
	MaxBytes   int      `json:"max_bytes"`
	Sources    []string `json:"sources"`
}

// NodeInfoFiles is the nodeinfo section of web_files.json.
type NodeInfoFiles struct {
	Path     string `json:"path"`
	MaxBytes int    `json:"max_bytes"`
	Source   string `json:"source"`
}

// HumansFiles is the humans section of web_files.json.
type HumansFiles struct {
	Path      string `json:"path"`
	MaxBytes  int    `json:"max_bytes"`
	MaxPeople int    `json:"max_people"`
	Source    string `json:"source"`
}

// CrossDomainFiles is the cross_domain section of web_files.json.
type CrossDomainFiles struct {
	Paths      []string `json:"paths"`
	MaxBytes   int      `json:"max_bytes"`
	MaxDomains int      `json:"max_domains"`
	Sources    []string `json:"sources"`
}

// StatusComponentProperty is the property the Statuspage reader keeps on
// a status page's home page URL for each component the page reports.
const StatusComponentProperty = "status_component"

// StatusPageFiles is the statuspage section of web_files.json.
type StatusPageFiles struct {
	Path          string   `json:"path"`
	Provider      string   `json:"provider"`
	MaxBytes      int      `json:"max_bytes"`
	MaxComponents int      `json:"max_components"`
	MaxNameLength int      `json:"max_name_length"`
	Sources       []string `json:"sources"`
}

var loadWebFiles = sync.OnceValue(func() WebFiles {
	var c WebFiles
	dec := json.NewDecoder(bytes.NewReader(webFilesJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("web_files.json: " + err.Error())
	}
	if err := c.validate(); err != "" {
		panic("web_files.json: " + err)
	}
	return c
})

func (c WebFiles) validate() string {
	r, s, a, x := c.Robots, c.Sitemaps, c.AppAssociation, c.CrossDomain
	switch {
	case !webPath(r.Path) || r.MaxBytes <= 0 || r.MaxDisallowed <= 0 || !webSource(r.Source):
		return "robots needs a path, max_bytes, max_disallowed and an https source"
	case !webPath(s.DefaultPath) || s.MaxBytes <= 0 || s.MaxSitemaps <= 0 || s.MaxChildren <= 0 ||
		s.MaxPages <= 0 || !webSource(s.Source) || !webExtensions(s.SkipExtensions):
		return "sitemaps needs a default_path, positive caps, lowercase skip_extensions and an https source"
	case !webPaths(a.AndroidPaths) || !webPaths(a.ApplePaths) || a.MaxBytes <= 0 || a.MaxApps <= 0 ||
		!webSource(a.AndroidSource) || !webSource(a.AppleSource):
		return "app_association needs android_paths, apple_paths, positive caps and https sources"
	case !webPaths(x.Paths) || x.MaxBytes <= 0 || x.MaxDomains <= 0 || !webSources(x.Sources):
		return "cross_domain needs paths, positive caps and https sources"
	}
	m, mx, n, h := c.Manifest, c.Matrix, c.NodeInfo, c.Humans
	switch {
	case !webPaths(m.Paths) || m.MaxBytes <= 0 || m.MaxApps <= 0 || !webSource(m.Source):
		return "manifest needs paths, positive caps and an https source"
	case !webPath(mx.ServerPath) || !webPath(mx.ClientPath) || mx.MaxBytes <= 0 || !webSources(mx.Sources):
		return "matrix needs server_path, client_path, max_bytes and https sources"
	case !webPath(n.Path) || n.MaxBytes <= 0 || !webSource(n.Source):
		return "nodeinfo needs a path, max_bytes and an https source"
	case !webPath(h.Path) || h.MaxBytes <= 0 || h.MaxPeople <= 0 || !webSource(h.Source):
		return "humans needs a path, positive caps and an https source"
	}
	if sp := c.StatusPage; !webPath(sp.Path) || sp.Provider == "" || sp.MaxBytes <= 0 || sp.MaxComponents <= 0 ||
		sp.MaxNameLength <= 0 || !webSources(sp.Sources) {
		return "statuspage needs a path, a provider, positive caps and https sources"
	}
	return ""
}

func webPath(p string) bool { return strings.HasPrefix(p, "/") }

func webPaths(ps []string) bool {
	for _, p := range ps {
		if !webPath(p) {
			return false
		}
	}
	return len(ps) > 0
}

func webSource(s string) bool { return strings.HasPrefix(s, "https://") }

func webSources(ss []string) bool {
	for _, s := range ss {
		if !webSource(s) {
			return false
		}
	}
	return len(ss) > 0
}

func webExtensions(exts []string) bool {
	for _, e := range exts {
		if !strings.HasPrefix(e, ".") || e != strings.ToLower(e) {
			return false
		}
	}
	return true
}

// WebFilesCatalog returns the web file catalog.
func WebFilesCatalog() WebFiles { return loadWebFiles() }
