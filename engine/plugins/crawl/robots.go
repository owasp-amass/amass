// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
)

// robotsRules are the rules of a robots.txt that apply to every crawler (the
// User-agent: * groups), read as RFC 9309 says: the longest matching rule
// wins, and Allow wins a tie.
type robotsRules struct {
	all   bool // nothing may be fetched (the file could not be read)
	rules []robotsRule
}

type robotsRule struct {
	allow   bool
	pattern string
}

// disallowAll is what a robots.txt that could not be read means.
var disallowAll = robotsRules{all: true}

// parseRobotsRules reads the rules of the groups for every crawler. A group
// is one or more User-agent lines and the rules after them; a crawler with no
// group of its own follows the * groups.
func parseRobotsRules(body string) robotsRules {
	var r robotsRules
	inStar, agents := false, false
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(field)) {
		case "user-agent":
			if !agents {
				// a new group starts
				inStar, agents = false, true
			}
			if value == "*" {
				inStar = true
			}
		case "allow", "disallow":
			agents = false
			// an empty Disallow allows everything
			if inStar && value != "" {
				r.rules = append(r.rules, robotsRule{allow: strings.EqualFold(field, "allow"), pattern: value})
			}
		default:
			agents = false
		}
	}
	return r
}

// allows reports whether a path (with its query) may be fetched.
func (r robotsRules) allows(path string) bool {
	if r.all {
		return false
	}
	if path == "" {
		path = "/"
	}
	best, allow := -1, true
	for _, rule := range r.rules {
		if !robotsMatch(rule.pattern, path) {
			continue
		}
		if n := len(rule.pattern); n > best || (n == best && rule.allow) {
			best, allow = n, rule.allow
		}
	}
	return allow
}

// robotsMatch reports whether a rule's pattern matches a path: a prefix, in
// which * matches any run of characters and a final $ the path's end.
func robotsMatch(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	parts := strings.Split(strings.TrimSuffix(pattern, "$"), "*")
	if len(parts) == 1 {
		if anchored {
			return path == parts[0]
		}
		return strings.HasPrefix(path, parts[0])
	}
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}

	// the middle parts match as early as they can, leaving the most room for
	// the last one
	pos := len(parts[0])
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(path[pos:], p)
		if i < 0 {
			return false
		}
		pos += i + len(p)
	}
	last := parts[len(parts)-1]
	if anchored {
		return len(path)-pos >= len(last) && strings.HasSuffix(path, last)
	}
	return strings.Contains(path[pos:], last)
}

// robots reads the origin's robots.txt as RFC 9309 says, storing each answer:
// its rules for every crawler when it answers 200; none when it answers 4xx,
// redirects to a host out of scope, or redirects more than robots_redirects
// times; and nothing allowed when it cannot be read (5xx, no answer). A
// redirect to a host in scope is followed. It also returns the outcome, for
// the log.
func (c *plugin) robots(ctx context.Context, s *store, origin string) (robotsRules, string) {
	raw := origin + "/robots.txt"
	var first *url.URL
	for hop := 0; ; hop++ {
		u, err := url.Parse(raw)
		if err != nil {
			return robotsRules{}, "unavailable: bad redirect"
		}
		if first == nil {
			first = u
		}
		host := strings.ToLower(u.Hostname())
		// read once a session: the web files' Robots-Sitemaps reads it too
		resp, err := support.FetchRobots(s.e, host, raw, c.rules.MaxBytes)
		if err != nil {
			return disallowAll, "unreadable: " + err.Error()
		}
		s.response(ctx, raw, host, resp.Status, resp.Header)

		switch {
		case resp.Status == http.StatusOK:
			return parseRobotsRules(string(resp.Body)), "rules"
		case resp.Status >= 300 && resp.Status < 400:
			next := resolve(u, resp.Location())
			nu, err := url.Parse(next)
			switch {
			case next == "" || err != nil:
				return robotsRules{}, fmt.Sprintf("unavailable: %d without a location", resp.Status)
			case hop >= c.rules.RobotsRedirects:
				return robotsRules{}, "unavailable: too many redirects"
			case !support.RedirectAllowed(first, nu, s.inScope):
				return robotsRules{}, "unavailable: redirects out of scope to " + next
			}
			raw = next
		case resp.Status >= 400 && resp.Status < 500:
			return robotsRules{}, fmt.Sprintf("none: %d", resp.Status)
		default:
			return disallowAll, fmt.Sprintf("unreadable: %d", resp.Status)
		}
	}
}
