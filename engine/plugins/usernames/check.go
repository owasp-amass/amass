// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// maxBody bounds the part of a platform's answer that is read for ties and
// links.
const maxBody = 1 << 20

// hit is a profile a platform has for a handle.
type hit struct {
	platform semantics.AccountPlatform
	handle   string // the platform handle asked about
	kind     string // the account type
	// verifiedBy is the footprint domain or address the profile names, or
	// the registered domain a platform proved as the handle; "" for a lead.
	verifiedBy string
	website    string // a footprint URL the profile names
	body       string
}

// tally counts the platforms' answers for one seed.
type tally struct {
	mu                                sync.Mutex
	found, verified, missing, unknown int
	// why says, for each platform whose answer was unknown, why: "budget"
	// (no GitHub requests left), "error" (no answer) or the status.
	why []string
}

func (t *tally) add(platform string, a semantics.Answer, verified bool, why string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if a == semantics.Unknown {
		t.why = append(t.why, platform+":"+why)
	}

	switch a {
	case semantics.Found:
		t.found++
		if verified {
			t.verified++
		}
	case semantics.Missing:
		t.missing++
	default:
		t.unknown++
	}
}

// run asks every platform that takes the seeds' kinds about each seed, the
// platforms at once (each is paced on its own), and stores each profile
// found.
func (u *usernames) run(e *et.Event, f support.Footprint, seeds []seed) {
	for _, s := range seeds {
		var t tally
		var wg sync.WaitGroup
		for _, p := range semantics.CheckedPlatforms() {
			handle := platformHandle(p.Check, s)
			if handle == "" || !u.first(e, p.Check.ID, handle) {
				continue
			}
			wg.Add(1)
			go func(p semantics.AccountPlatform) {
				defer wg.Done()
				h, a, why := u.ask(e, p, handle, f, s)
				t.add(p.Platform, a, h != nil && h.verifiedBy != "", why)
				if h != nil {
					u.store(e, s, f, *h)
				}
			}(p)
		}
		wg.Wait()

		if t.found+t.missing+t.unknown > 0 {
			sort.Strings(t.why)
			e.Session.Log().Info("username checks", "handle", s.handle, "seed", s.kind, "found", t.found,
				"verified", t.verified, "missing", t.missing, "unknown", t.unknown,
				"unknown_why", strings.Join(t.why, " "),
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

// first reports whether the session has not asked a platform about a handle
// yet, and marks it asked.
func (u *usernames) first(e *et.Event, platform, handle string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	key := e.Session.ID().String() + "|" + platform + ":" + strings.ToLower(handle)
	if u.seen[key] {
		return false
	}
	u.seen[key] = true
	return true
}

// ask puts the check to the platform, and returns the profile when it has
// one; for an unknown answer, it says why.
func (u *usernames) ask(e *et.Event, p semantics.AccountPlatform, handle string, f support.Footprint,
	s seed) (*hit, semantics.Answer, string) {
	c := p.Check
	if c.Budget == "github" && !u.budget() {
		return nil, semantics.Unknown, "budget"
	}
	_ = support.WaitLimit(e.Session.Ctx(), u.limiters(c.ID, c.RequestsPerMinute))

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
		h.verifiedBy = handle
	} else {
		h.verifiedBy, h.website = ties(f, body)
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

// ties returns what a profile names in the footprint: a URL's host, an email
// address or a bare host name, and the first footprint URL it names.
func ties(f support.Footprint, body string) (by, website string) {
	for _, l := range links(body) {
		if f.Host(l) != "" {
			return f.Host(l), l
		}
	}
	for _, m := range emailRE.FindAllStringSubmatch(body, -1) {
		if f.DomainOf(m[1]) != "" {
			return strings.ToLower(m[0]), ""
		}
	}
	for _, h := range hostRE.FindAllString(body, -1) {
		if d := f.DomainOf(h); d != "" {
			return d, ""
		}
	}
	return "", ""
}
