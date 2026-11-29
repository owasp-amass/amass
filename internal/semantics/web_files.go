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
	CrossDomain    CrossDomainFiles    `json:"cross_domain"`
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

// CrossDomainFiles is the cross_domain section of web_files.json.
type CrossDomainFiles struct {
	Paths      []string `json:"paths"`
	MaxBytes   int      `json:"max_bytes"`
	MaxDomains int      `json:"max_domains"`
	Sources    []string `json:"sources"`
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
	case !webPaths(x.Paths) || x.MaxBytes <= 0 || x.MaxDomains <= 0 || len(x.Sources) == 0:
		return "cross_domain needs paths, positive caps and sources"
	}
	for _, src := range x.Sources {
		if !webSource(src) {
			return "cross_domain sources must be https"
		}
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
