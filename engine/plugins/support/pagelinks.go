// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// PageLinks returns the http(s) URLs a page's anchors (a and area href)
// link to, resolved against base, without fragments, each once and in page
// order, at most max. A page read from an archive as captured (id_) keeps
// the site's own links, so they are read the same way.
func PageLinks(base, body string, max int) []string {
	b, err := url.Parse(base)
	if err != nil || max <= 0 {
		return nil
	}

	var out []string
	seen := map[string]bool{}
	z := html.NewTokenizer(strings.NewReader(body))
	for len(out) < max {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if tag := string(name); (tag != "a" && tag != "area") || !hasAttr {
			continue
		}
		for {
			key, val, more := z.TagAttr()
			if string(key) == "href" {
				if u := pageLink(b, string(val)); u != "" && !seen[u] {
					seen[u] = true
					out = append(out, u)
				}
			}
			if !more {
				break
			}
		}
	}
	return out
}

// pageLink resolves ref against base as an absolute http(s) URL without its
// fragment, with the scheme and host in lower case, or "" for any other
// reference (mailto, javascript, data).
func pageLink(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return ""
	}
	u.Scheme, u.Fragment, u.RawFragment, u.User = scheme, "", "", nil
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}
