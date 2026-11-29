// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package usernames asks public platforms, without signing in, whether
// handles taken from the footprint have profiles there (semantics
// account_platforms.json, the platforms with a check). The handles are the
// organization's: those its stored profile URLs name, each in-scope
// registered domain's first label and, where a platform proves domain
// handles, the domain itself; and people's: the local parts of in-scope
// email addresses and the usernames of in-scope directory accounts. Every
// profile found is stored as an Account with its profile page and the asset
// its handle came from (username_seed). A profile is verified when it names
// a website or email address in the footprint; an unverified one is a lead
// (two people can hold one handle) and is stored with low confidence. A
// verified profile's links to other platforms' profiles are stored too.
package usernames

import (
	"log/slog"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"golang.org/x/time/rate"
)

// Confidence of a verified profile and of a lead.
const (
	verifiedConfidence = 80
	leadConfidence     = 30
)

type usernames struct {
	name     string
	log      *slog.Logger
	source   *et.Source // verified profiles and the profiles they link
	lead     *et.Source // profiles nothing ties to the footprint
	budget   func() bool
	limiters func(id string, perMinute int) *rate.Limiter

	mu      sync.Mutex
	seen    map[string]bool // session|platform:handle already asked
	persons map[string]int  // people's handles asked in each session
}

func NewUsernames() et.Plugin {
	var lmu sync.Mutex
	lims := map[string]*rate.Limiter{}
	return &usernames{
		name:   "Usernames",
		source: &et.Source{Name: "Usernames", Confidence: verifiedConfidence},
		lead:   &et.Source{Name: "Usernames", Confidence: leadConfidence},
		budget: support.GitHubRequestAllowed,
		limiters: func(id string, perMinute int) *rate.Limiter {
			lmu.Lock()
			defer lmu.Unlock()
			if l, ok := lims[id]; ok {
				return l
			}
			l := rate.NewLimiter(rate.Every(time.Minute/time.Duration(perMinute)), 1)
			lims[id] = l
			return l
		},
		seen:    make(map[string]bool),
		persons: make(map[string]int),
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
