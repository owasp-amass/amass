// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// siteKeys returns the keys that tell whether two hosts' first pages are the
// same page, so a host serving another host's site (a catch-all virtual
// host) is recognized. Two pages are the same when they share a key:
//
//   - body: the same path and body, with each host's own name left out, so
//     links to itself do not tell two copies of a site apart;
//   - shape: the same path, title and set of link targets, a link to the
//     host itself counted by its path and any other without its query. A
//     site often gives each host's copy bytes of its own (a form token from
//     the content management system, markup a CDN adds in front of one host
//     and not another), which the body key never matches. A page with fewer
//     than minLinks distinct targets has no shape key: too little to tell
//     one site from another.
func siteKeys(host string, p Page, minLinks int) []string {
	host = strings.ToLower(host)
	var path string
	if u, err := url.Parse(p.URL); err == nil {
		path = u.RequestURI()
	}

	h := sha256.New()
	_, _ = h.Write([]byte(path + "\n"))
	_, _ = h.Write(bytes.ReplaceAll(bytes.ToLower(p.Body), []byte(host), nil))
	keys := []string{"body|" + hex.EncodeToString(h.Sum(nil))}

	var targets []string
	for _, l := range p.Links {
		u, err := url.Parse(l)
		if err != nil {
			continue
		}
		if strings.EqualFold(u.Hostname(), host) {
			targets = append(targets, u.Path)
		} else {
			targets = append(targets, strings.ToLower(u.Scheme+"://"+u.Host)+u.Path)
		}
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	if minLinks > 0 && len(targets) >= minLinks {
		h := sha256.New()
		_, _ = h.Write([]byte(path + "\n" + p.Title + "\n" + strings.Join(targets, "\n")))
		keys = append(keys, "shape|"+hex.EncodeToString(h.Sum(nil)))
	}
	return keys
}

// errSameSite stops a crawl whose home page is a site already crawled.
var errSameSite = errors.New("the home page is a site already crawled")

// sameSite returns the host crawled earlier in the session whose first page
// answered 200 was the same page as host's (siteKeys: the same body, or the
// same title and link targets), or "" after recording host's as the first.
func (c *plugin) sameSite(e *et.Event, host string, p Page) string {
	keys := siteKeys(host, p, c.rules.SameSiteMinLinks)

	c.mu.Lock()
	defer c.mu.Unlock()

	sites := c.memory(e.Session).sites
	for _, k := range keys {
		if first, ok := sites[k]; ok && first != host {
			return first
		}
	}
	for _, k := range keys {
		sites[k] = host
	}
	return ""
}

// knownSameSite returns the home page URL a host's home page (at home) was
// found to repeat since, from its same_site_as property, or "".
func (c *plugin) knownSameSite(ctx context.Context, e *et.Event, home string, since time.Time) string {
	ent := c.urlEntity(ctx, e, home)
	if ent == nil {
		return ""
	}
	tags, err := e.Session.DB().FindEntityTags(ctx, ent, since, semantics.SameSiteProperty)
	if err != nil || len(tags) == 0 {
		return ""
	}
	return tags[0].Property.Value()
}
