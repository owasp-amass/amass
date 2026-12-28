// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package usernames asks public platforms, without signing in, whether
// handles taken from the footprint have profiles there. Each platform with a
// check in semantics account_platforms.json is its own plugin, named by the
// check's plugin field (Keybase, Mastodon-Social, Bluesky…), so each data
// source has its own transformations (FQDN->Keybase), TTL and pacing. The
// handles are the organization's: those its stored profile URLs name, each
// in-scope registered domain's first label and, where a platform proves
// domain handles, the domain itself; and people's: the local parts of
// in-scope email addresses that are a person's, and the usernames of
// in-scope directory accounts. Every profile found is stored as an Account
// with its profile page and the asset its handle came from (shares_username).
// A profile is verified when somebody other than its writer vouches for it:
// the platform resolved the domain as the handle, or a page in scope links
// to it. Any other is a lead (two people can hold one handle, and whoever
// holds it writes the profile), stored with low confidence and with what it
// says of itself that ties it to the scope. A verified profile's links to
// other platforms' profiles are stored too.
package usernames

import (
	"log/slog"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	"golang.org/x/time/rate"
)

// Confidence of a verified profile and of a lead.
const (
	verifiedConfidence = 80
	leadConfidence     = 30
)

// usernames is one platform's plugin.
type usernames struct {
	name     string
	platform semantics.AccountPlatform
	log      *slog.Logger
	source   *et.Source // verified profiles and the profiles they link
	lead     *et.Source // profiles nothing ties to the scope
	rlimit   *rate.Limiter
	budget   func() bool

	mu   sync.Mutex
	seen map[string]bool // session|handle already asked
}

// Plugins returns a constructor for each platform with a check, for the
// engine's plugin list.
func Plugins() []func() et.Plugin {
	var out []func() et.Plugin
	for _, p := range semantics.CheckedPlatforms() {
		out = append(out, func() et.Plugin { return newPlatform(p) })
	}
	return out
}

func newPlatform(p semantics.AccountPlatform) *usernames {
	c := p.Check
	return &usernames{
		name:     c.Plugin,
		platform: p,
		source:   &et.Source{Name: c.Plugin, Confidence: verifiedConfidence},
		lead:     &et.Source{Name: c.Plugin, Confidence: leadConfidence},
		rlimit:   rate.NewLimiter(rate.Every(time.Minute/time.Duration(c.RequestsPerMinute)), 1),
		budget:   support.GitHubRequestAllowed,
		seen:     make(map[string]bool),
	}
}

func (u *usernames) Name() string { return u.name }

func (u *usernames) Start(r et.Registry) error {
	u.log = r.Log().WithGroup("plugin").With("name", u.name)

	for _, h := range []struct {
		suffix string
		atype  oam.AssetType
		cb     func(*et.Event) error
	}{
		{"-Domain-Handler", oam.FQDN, u.domain},
		{"-Email-Handler", oam.Identifier, u.email},
		{"-Directory-Handler", oam.Account, u.directory},
	} {
		if err := r.RegisterHandler(&et.Handler{
			Plugin:       u,
			Name:         u.name + h.suffix,
			Position:     42,
			MaxInstances: support.MinHandlerInstances,
			Transforms:   []string{string(oam.Account), string(oam.URL)},
			EventType:    h.atype,
			Callback:     h.cb,
		}); err != nil {
			return err
		}
	}

	u.log.Info("Plugin started")
	return nil
}

func (u *usernames) Stop() { u.log.Info("Plugin stopped") }
