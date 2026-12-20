// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// CROWlerOption is the options section that names a CROWler
// (github.com/pzaino/thecrowler), the heavier web crawler: it reads the sites
// of the live web hosts in scope in a browser, where the built-in crawler
// reads their HTML alone. The built-in crawler is the default, and crawls
// whenever the section is not set, is not right, or the CROWler it names
// cannot be reached.
const CROWlerOption = "crowler"

// The limits of options.crowler.
const (
	// DefaultCROWlerWait is how long one site's crawl may take, from the
	// moment the CROWler begins it, when wait is not set. The time a site
	// waits its turn in the CROWler's own queue does not count.
	DefaultCROWlerWait = 30 * time.Minute
	minCROWlerWait     = time.Minute
	maxCROWlerWait     = 6 * time.Hour
	// maxCROWlerSites is the highest sites accepted: a cap on how many
	// sites a session keeps with the CROWler at once. Not set, there is
	// none: every site is handed over as soon as it is found, and the
	// CROWler crawls them as it has room.
	maxCROWlerSites = 16
)

// CROWlerSettings is options.crowler. Problem says why the section cannot be
// used, when it cannot: the CROWler is then left alone and the built-in
// crawler crawls, so a mistake in the section never stops a run. The
// account's name and password are never set here: they are the data source
// credentials CROWler username and CROWler password.
type CROWlerSettings struct {
	// URL is the address of the CROWler's General API, without a trailing
	// slash.
	URL string `json:"url,omitempty"`
	// AllowHTTP lets URL be plain HTTP, for a CROWler on a trusted private
	// network such as the Compose stack's.
	AllowHTTP bool `json:"allow_http,omitempty"`
	// Off is set by enabled: false, which leaves the CROWler alone.
	Off bool `json:"off,omitempty"`
	// Wait and Sites are the limits; zero means the default.
	Wait  time.Duration `json:"wait,omitempty"`
	Sites int           `json:"sites,omitempty"`
	// Images is the folder, as Amass sees it, where the CROWler writes the
	// screenshots it takes (its image_storage path). Set, a site's start
	// page is marked with the screenshot the CROWler took of it, and the
	// Explorer shows it. Not set, screenshots are left alone.
	Images string `json:"images,omitempty"`
	// Problem is why the section cannot be used, or "".
	Problem string `json:"problem,omitempty"`
}

// crowlerKeys are the settings options.crowler takes.
var crowlerKeys = []string{"url", "allow_http", "enabled", "wait", "sites", "images"}

// loadCROWlerSettings reads options.crowler. It never fails: a section that
// cannot be used is kept with its Problem, for the engine to log, and the
// built-in crawler crawls.
func (c *Config) loadCROWlerSettings(cfg *Config) error {
	raw, ok := c.Options[CROWlerOption]
	if !ok || raw == nil {
		return nil
	}

	set := &CROWlerSettings{}
	c.CROWler = set
	section, ok := raw.(map[string]interface{})
	if !ok {
		set.Problem = "options.crowler must hold settings (url, allow_http, enabled, wait, sites, images)"
		return nil
	}

	var problems []string
	keys := make([]string, 0, len(section))
	for k := range section {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := section[k]
		switch strings.ToLower(k) {
		case "url":
			s, _ := v.(string)
			set.URL = strings.TrimRight(strings.TrimSpace(s), "/")
		case "allow_http":
			b, ok := v.(bool)
			if !ok {
				problems = append(problems, "allow_http must be true or false")
			}
			set.AllowHTTP = b
		case "enabled":
			b, ok := v.(bool)
			if !ok {
				problems = append(problems, "enabled must be true or false")
			}
			set.Off = ok && !b
		case "wait":
			s, _ := v.(string)
			d, err := time.ParseDuration(strings.TrimSpace(s))
			if err != nil || d < minCROWlerWait || d > maxCROWlerWait {
				problems = append(problems, fmt.Sprintf("wait must be a duration from %s to %s, such as \"30m\"",
					minCROWlerWait, maxCROWlerWait))
				continue
			}
			set.Wait = d
		case "sites":
			n, ok := wholeNumber(v)
			if !ok || n < 1 || n > maxCROWlerSites {
				problems = append(problems, fmt.Sprintf("sites must be a whole number from 1 to %d", maxCROWlerSites))
				continue
			}
			set.Sites = n
		case "images":
			dir, _ := v.(string)
			if dir = strings.TrimSpace(dir); dir == "" || strings.ContainsRune(dir, 0) {
				problems = append(problems, "images must be the path of the folder the CROWler writes its "+
					"screenshots to")
				continue
			}
			set.Images = dir
		default:
			if secretNamed(k) {
				problems = append(problems, k+" is not set here: store the account with amass secrets set CROWler "+
					"username and amass secrets set CROWler password")
				continue
			}
			problems = append(problems, "unknown setting "+k+" (it takes "+strings.Join(crowlerKeys, ", ")+")")
		}
	}

	switch u, err := url.Parse(set.URL); {
	case set.URL == "":
		problems = append(problems, "url is not set")
	case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "":
		problems = append(problems, "url must be an http or https address with a host and no account, query or fragment")
	case u.Scheme == "http" && !set.AllowHTTP:
		problems = append(problems, "url is plain HTTP, which sends the account's password in the clear: use https, "+
			"or set allow_http: true for a CROWler on a trusted private network")
	}
	set.Problem = strings.Join(problems, "; ")
	return nil
}

// secretNamed reports whether a setting's name is that of a credential: one
// of the names options.export refuses (secretSettings), or an account's.
func secretNamed(k string) bool {
	for _, name := range append([]string{"username", "user", "login"}, secretSettings...) {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// CROWlerWait returns how long one site's crawl may take once the CROWler
// has begun it.
func (s *CROWlerSettings) CROWlerWait() time.Duration {
	if s == nil || s.Wait <= 0 {
		return DefaultCROWlerWait
	}
	return s.Wait
}

// CROWlerSites returns the most sites the session keeps with the CROWler at
// once, or 0 when there is no cap: every site is handed over at once.
func (s *CROWlerSettings) CROWlerSites() int {
	if s == nil || s.Sites <= 0 {
		return 0
	}
	return s.Sites
}

// CROWlerImages returns the folder the CROWler writes its screenshots to, as
// Amass sees it, or "" when none is named or the section has a Problem. A
// CROWler that is turned off takes no more, and those it took are still
// shown.
func (s *CROWlerSettings) CROWlerImages() string {
	if s == nil || s.Problem != "" {
		return ""
	}
	return s.Images
}

// CROWlerImagesOf returns the folder of the CROWler's screenshots that the
// configuration file names (options.crowler.images), reading only that
// section, or "" when it names none or cannot be read. The server that
// draws the Explorer asks again for every page it shows, so that a folder
// named after it started is the one it reads.
func CROWlerImagesOf(file string) string {
	if file == "" {
		return ""
	}
	c, err := optionsOf(file)
	if err != nil {
		return ""
	}
	if err := c.loadCROWlerSettings(c); err != nil {
		return ""
	}
	return c.CROWler.CROWlerImages()
}

// Usable reports whether the section names a CROWler to use: it is set, it
// is not turned off and it has no Problem.
func (s *CROWlerSettings) Usable() bool {
	return s != nil && !s.Off && s.Problem == "" && s.URL != ""
}
