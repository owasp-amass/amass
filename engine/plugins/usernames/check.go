// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// maxBody bounds the part of a platform's answer that is read for ties and
// links.
const maxBody = 1 << 20

// hit is a profile a platform has for a handle.
type hit struct {
	platform semantics.AccountPlatform
	handle   string // the platform handle asked about
	kind     string // the account type
	// verifiedBy is what proves the profile is the subject's, and
	// confidence how strongly: the platform resolved the domain as the
	// handle, or a page in scope links to the profile; "" and 0 for a lead.
	verifiedBy string
	confidence int
	// tiedBy is what the profile says of itself that ties it to the scope
	// (support.ProfileTie), and tied how strongly; "" and 0 when it says
	// nothing. It is the profile's own word, which whoever holds the handle
	// can write: it makes a lead worth a look, and never verifies one.
	tiedBy  string
	tied    int
	website string // a footprint URL the profile names
	body    string
}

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
			u.store(e, f, s, *h)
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
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General,
		&amasshttp.Request{URL: c.URLFor(handle), MaxBytes: maxBody, Truncate: true})
	if err != nil || resp == nil {
		return nil, semantics.Unknown, "error"
	}
	body := resp.Body

	answer, kind := c.Judge(resp.StatusCode, body)
	if answer != semantics.Found {
		return nil, answer, strconv.Itoa(resp.StatusCode)
	}
	h := &hit{platform: p, handle: handle, kind: kind, body: body}
	if s.domain {
		// The platform resolved the domain as a handle, which only the
		// domain's holder can set up.
		h.verifiedBy, h.confidence = handle, support.TieDomainHandle
	} else {
		h.tiedBy, h.website, h.tied = support.ProfileTie(e.Session.Scope(), f, body)
		// The subject's own pages vouch for a profile they link to.
		if support.ProfileLinkedFromScope(e, p.Check.ProfileFor(handle)) {
			h.verifiedBy, h.confidence = support.LinkedByScope, support.TieLinkedByScope
		}
	}
	return h, answer, ""
}
