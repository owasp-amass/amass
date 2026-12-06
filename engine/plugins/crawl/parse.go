// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// linkAttrs are the elements whose attribute names a page a browser goes to
// or loads into the page (HTML links and embedded browsing contexts).
var linkAttrs = map[string]string{
	"a": "href", "area": "href", "link": "href", "iframe": "src", "frame": "src",
}

// parsePage reads a page's title, the URLs it links to, the scripts it loads
// (and which of them it loads without an integrity hash) and its forms, resolved against its URL (or its base element), at most
// maxLinks links and scripts together, and as many forms, and as many
// addresses and numbers of mailto: and tel: links.
func parsePage(pageURL string, body []byte, maxLinks int, p *Page) {
	base, err := url.Parse(pageURL)
	if err != nil {
		return
	}

	seen := map[string]bool{}
	add := func(list *[]string, ref string) {
		if len(seen) >= maxLinks {
			return
		}
		if u := resolve(base, ref); u != "" && !seen[u] {
			seen[u] = true
			*list = append(*list, u)
		}
	}

	// a mailto: or tel: link gives its addresses or numbers, without the
	// subject or other fields that may follow them
	contacts := map[string]bool{}
	contact := func(href string) {
		scheme, rest, ok := strings.Cut(href, ":")
		if !ok || len(contacts) >= maxLinks {
			return
		}

		var list *[]string
		switch strings.ToLower(scheme) {
		case "mailto":
			list = &p.Emails
		case "tel":
			list = &p.Phones
		default:
			return
		}
		rest, _, _ = strings.Cut(rest, "?")
		for _, v := range strings.Split(rest, ",") {
			// one link may list any number of addresses
			if len(contacts) >= maxLinks {
				return
			}
			v, err := url.PathUnescape(v)
			if v = strings.TrimSpace(v); err == nil && v != "" && !contacts[v] {
				contacts[v] = true
				*list = append(*list, v)
			}
		}
	}

	// a page may open any number of forms
	var form *Form
	keep := func(f *Form) {
		if len(p.Forms) < maxLinks {
			p.Forms = append(p.Forms, *f)
		}
	}
	var ogURL string
	defer func() {
		if p.Canonical == "" {
			p.Canonical = ogURL
		}
	}()
	inTitle := false
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			if form != nil {
				keep(form)
			}
			return
		case html.TextToken:
			if inTitle && p.Title == "" {
				p.Title = strings.Join(strings.Fields(string(z.Text())), " ")
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "title":
				inTitle = false
			case "form":
				if form != nil {
					keep(form)
					form = nil
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, _ := z.TagName()
			attrs := tagAttrs(z)
			switch tag := string(name); tag {
			case "title":
				inTitle = true
			case "base":
				if b, err := base.Parse(attrs["href"]); err == nil && attrs["href"] != "" {
					base = b
				}
			case "script":
				if attrs["src"] != "" {
					n := len(p.Scripts)
					add(&p.Scripts, attrs["src"])
					if len(p.Scripts) > n && attrs["integrity"] == "" {
						p.Unpinned = append(p.Unpinned, p.Scripts[n])
					}
				}
			case "meta":
				if strings.EqualFold(attrs["http-equiv"], "refresh") {
					add(&p.Links, refreshURL(attrs["content"]))
				}
				if strings.EqualFold(attrs["name"], "generator") && p.Generator == "" {
					p.Generator = strings.Join(strings.Fields(attrs["content"]), " ")
				}
				if strings.EqualFold(attrs["property"], "og:url") && ogURL == "" {
					ogURL = resolve(base, attrs["content"])
				}
			case "form":
				if form != nil {
					keep(form)
				}
				action := resolve(base, attrs["action"])
				if attrs["action"] == "" {
					action = resolve(base, base.String())
				}
				form = &Form{Action: action, Method: strings.ToUpper(strings.TrimSpace(attrs["method"]))}
				if form.Method == "" {
					form.Method = "GET"
				}
			case "input":
				if form != nil && strings.EqualFold(attrs["type"], "password") {
					form.Password = true
				}
			default:
				if tag == "link" && hasToken(attrs["rel"], "canonical") && p.Canonical == "" {
					p.Canonical = resolve(base, attrs["href"])
				}
				if attr, ok := linkAttrs[tag]; ok && attrs[attr] != "" {
					add(&p.Links, attrs[attr])
					contact(attrs[attr])
				}
			}
		}
	}
}

// tagAttrs returns the current tag's attributes, lowercase names.
func tagAttrs(z *html.Tokenizer) map[string]string {
	out := map[string]string{}
	for {
		k, v, more := z.TagAttr()
		if len(k) > 0 {
			out[strings.ToLower(string(k))] = strings.TrimSpace(string(v))
		}
		if !more {
			return out
		}
	}
}

// refreshURL returns the URL of a meta refresh's content ("5; url=/next").
func refreshURL(content string) string {
	_, rest, ok := strings.Cut(content, ";")
	if !ok {
		return ""
	}
	rest = strings.TrimSpace(rest)
	if len(rest) > 4 && strings.EqualFold(rest[:4], "url=") {
		return strings.Trim(strings.TrimSpace(rest[4:]), `"'`)
	}
	return ""
}

// resolve returns a reference as an absolute http(s) URL against base,
// without its fragment, with the scheme and host in lower case and the
// scheme's default port dropped, or "" for any other reference (mailto,
// javascript, data).
func resolve(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || base == nil {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	return normalize(u)
}

// normalize returns an http(s) URL in the form the crawl compares, or "".
func normalize(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return ""
	}
	out := *u
	out.Scheme, out.Fragment, out.RawFragment, out.User = scheme, "", "", nil
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if port != "" && !defaultPort {
		host += ":" + port
	}
	out.Host = host
	if out.Path == "" {
		out.Path = "/"
	}
	return out.String()
}

// hasToken reports whether a space-separated attribute value, such as a
// link's rel, holds token, case ignored.
func hasToken(value, token string) bool {
	for _, f := range strings.Fields(value) {
		if strings.EqualFold(f, token) {
			return true
		}
	}
	return false
}
