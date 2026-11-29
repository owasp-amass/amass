// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// maxBody bounds the part of a platform's answer that is read for ties and
// links.
const maxBody = 1 << 20

// hit is a profile a platform has for a handle.
type hit struct {
	platform semantics.AccountPlatform
	handle   string // the platform handle asked about
	kind     string // the account type
	// verifiedBy is what ties the profile to the scope (see tie), and
	// confidence how strongly; "" and 0 for a lead.
	verifiedBy string
	confidence int
	website    string // a footprint URL the profile names
	body       string
}

// Confidence of each tie between a profile and the scope.
const (
	domainHandleConfidence = 95 // the platform proved the domain as the handle
	urlConfidence          = 90 // a URL on a footprint domain
	emailConfidence        = 90 // an address at a footprint domain
	hostConfidence         = 85 // a bare footprint host name
	phoneConfidence        = 85 // an in-scope phone number
	orgNameConfidence      = 80 // an in-scope organization's exact name
)

// run asks the platform about each seed, and stores each profile found.
// A profile found, or an answer that says neither found nor missing, is
// logged; a missing profile is not.
func (u *usernames) run(e *et.Event, f support.Footprint, seeds []seed) {
	for _, s := range seeds {
		handle := platformHandle(u.platform.Check, s)
		if handle == "" || !u.first(e, handle) {
			continue
		}

		h, a, why := u.ask(e, handle, f, s)
		switch a {
		case semantics.Found:
			u.store(e, s, *h)
		case semantics.Unknown:
			e.Session.Log().Info("username check unknown", "handle", handle, "seed", s.kind, "why", why,
				slog.Group("plugin", "name", u.name, "handler", u.name+"-Handler"))
		}
	}
}

// platformHandle is the handle to ask a platform about for a seed, or "".
func platformHandle(c *semantics.AccountCheck, s seed) string {
	if !c.Asks(s.kind) {
		return ""
	}
	if s.domain {
		if !c.DomainHandles {
			return ""
		}
		return s.handle
	}
	return c.PlatformHandle(s.handle)
}

// first reports whether the session has not asked the platform about a
// handle yet, and marks it asked.
func (u *usernames) first(e *et.Event, handle string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	key := e.Session.ID().String() + "|" + strings.ToLower(handle)
	if u.seen[key] {
		return false
	}
	u.seen[key] = true
	return true
}

// ask puts the check to the platform, and returns the profile when it has
// one; for an unknown answer, it says why.
func (u *usernames) ask(e *et.Event, handle string, f support.Footprint, s seed) (*hit, semantics.Answer,
	string) {
	p, c := u.platform, u.platform.Check
	if c.Budget == "github" && !u.budget() {
		return nil, semantics.Unknown, "budget"
	}
	_ = support.WaitLimit(e.Session.Ctx(), u.rlimit)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: c.URLFor(handle)})
	if err != nil || resp == nil {
		return nil, semantics.Unknown, "error"
	}
	body := resp.Body
	if len(body) > maxBody {
		body = body[:maxBody]
	}

	answer, kind := c.Judge(resp.StatusCode, body)
	if answer != semantics.Found {
		return nil, answer, strconv.Itoa(resp.StatusCode)
	}
	h := &hit{platform: p, handle: handle, kind: kind, body: body}
	if s.domain {
		// The platform resolved the domain as a handle, which only the
		// domain's holder can set up.
		h.verifiedBy, h.confidence = handle, domainHandleConfidence
	} else {
		h.verifiedBy, h.website, h.confidence = tie(e.Session.Scope(), f, body)
	}
	return h, answer, ""
}

var (
	urlRE   = regexp.MustCompile(`(?i)https?:\\?/\\?/(?:\\/|[^\s"'<>\\()])+`)
	hostRE  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`)
	emailRE = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,63})\b`)
)

// links are the URLs in a platform's answer, with JSON's escaped slashes
// undone.
func links(body string) []string {
	var out []string
	for _, m := range urlRE.FindAllString(body, -1) {
		out = append(out, strings.TrimRight(strings.ReplaceAll(m, `\/`, "/"), ".,;:"))
	}
	return out
}

// tie returns what ties a profile to the scope, the first footprint URL it
// names, and how strongly it ties: a URL on a footprint domain, an address
// at one, a bare footprint host name, then, from what the profile says of
// itself (profileParts), an in-scope phone number or the exact name of an
// in-scope organization. A near-match name does not tie: unrelated
// organizations share names, so it stays a lead.
func tie(sc et.Scope, f support.Footprint, body string) (by, website string, confidence int) {
	for _, l := range links(body) {
		if d := f.Host(l); d != "" {
			return d, l, urlConfidence
		}
	}
	for _, m := range emailRE.FindAllStringSubmatch(body, -1) {
		if f.DomainOf(m[1]) != "" {
			return strings.ToLower(m[0]), "", emailConfidence
		}
	}
	for _, h := range hostRE.FindAllString(body, -1) {
		if d := f.DomainOf(h); d != "" {
			return d, "", hostConfidence
		}
	}
	if sc == nil {
		return "", "", 0
	}

	parts := profileParts(body)
	for _, part := range semantics.ProfileSummaryParts {
		for _, v := range parts[part] {
			for _, raw := range phoneRE.FindAllString(v, -1) {
				if ph := profilePhone(raw); ph != nil {
					if _, acc := sc.IsAssetInScope(ph, 0); acc > 0 {
						return ph.E164, "", phoneConfidence
					}
				}
			}
		}
	}
	for _, part := range []string{"organization", "name"} {
		for _, v := range parts[part] {
			if _, acc := sc.IsAssetInScope(&oamorg.Organization{Name: v}, 100); acc >= 100 {
				return v, "", orgNameConfidence
			}
		}
	}
	return "", "", 0
}

// phoneRE finds phone-number-like text in what a profile says of itself.
var phoneRE = regexp.MustCompile(`\+?\d[\d\s().-]{7,}\d`)

// profilePhone reads a phone number a profile gives: international form
// first, then as a North American number.
func profilePhone(raw string) *oamcon.Phone {
	if ph := support.PhoneToOAMPhone(raw, "", ""); ph != nil {
		return ph
	}
	return support.PhoneToOAMPhone(raw, "", "US")
}
