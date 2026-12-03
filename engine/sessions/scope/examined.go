// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"sync"

	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// examined holds the registered domains the expansion is examining:
// candidates left for review, about which a registry and a resolver are
// asked (et.StandingExamined). A domain whose examination ended (Unexamine)
// stays in the map as false: it counts toward the session's limit once,
// and can be examined again. The marks are this worker's alone; a job's
// other workers do not see them.
type examined struct {
	sync.Mutex
	domains map[string]bool
}

// examineLimits are the bounds of the examination (options.examine): the
// candidates a session examines, and the held names under one that are
// queued again when it is marked.
func (s *Scope) examineLimits() (candidates, names int) {
	if s.Session == nil {
		return config.DefaultExamineCandidates, config.DefaultExamineNames
	}
	return s.Session.Config().ExamineLimits()
}

// examinedDomain is the registered domain an asset is examined under: that
// of an FQDN's name, or of the domain a DomainRecord is for. Other assets
// have none.
func examinedDomain(a oam.Asset) string {
	switch v := a.(type) {
	case *oamdns.FQDN:
		return amassdns.RegistrableDomain(v.Name)
	case *oamreg.DomainRecord:
		return amassdns.RegistrableDomain(v.Domain)
	}
	return ""
}

// examines reports whether the asset is a name at or under a domain being
// examined, or the registration record of one.
func (s *Scope) examines(a oam.Asset) bool {
	s.ex.Lock()
	defer s.ex.Unlock()
	if len(s.ex.domains) == 0 {
		return false
	}
	return s.ex.domains[examinedDomain(a)]
}

// Examine implements et.Admitter. The name's registered domain is marked,
// cached standings are judged again, and the name is queued, with the held
// names under the domain, for the handlers that examine (et.Handler.Examines).
// A name in the footprint or waiting for a decision is not examined, nor one
// the session's blacklist names.
func (s *Scope) Examine(e *dbt.Entity) bool {
	if e == nil || e.Asset == nil {
		return false
	}
	if _, ok := e.Asset.(*oamdns.FQDN); !ok {
		return false
	}
	domain := examinedDomain(e.Asset)
	if domain == "" || s.IsBlacklisted(e.Asset) {
		return false
	}
	switch s.Standing(e.Asset) {
	case et.Unconsidered, et.StandingRejected:
	default:
		return false
	}

	maxCandidates, maxNames := s.examineLimits()
	s.ex.Lock()
	// a domain examined before does not count toward the limit again
	was, known := s.ex.domains[domain]
	if was || (!known && len(s.ex.domains) >= maxCandidates) {
		s.ex.Unlock()
		return false
	}
	if s.ex.domains == nil {
		s.ex.domains = map[string]bool{}
	}
	s.ex.domains[domain] = true
	s.ex.Unlock()

	queue := []*dbt.Entity{e}
	s.st.Lock()
	s.st.version++
	for id, h := range s.st.held {
		if len(queue) > maxNames {
			break
		}
		if id != e.ID && examinedDomain(h.Asset) == domain {
			queue = append(queue, h)
			delete(s.st.held, id)
		}
	}
	delete(s.st.held, e.ID)
	s.st.Unlock()

	if s.Session != nil && s.Session.Backlog() != nil {
		for _, q := range queue {
			_ = s.Session.Backlog().Enqueue(q)
		}
	}
	return true
}

// Unexamine implements et.Admitter. Cached standings are judged again, so
// what stood as examined through the domain no longer does.
func (s *Scope) Unexamine(name string) bool {
	domain := amassdns.RegistrableDomain(name)
	if domain == "" {
		return false
	}

	s.ex.Lock()
	was := s.ex.domains[domain]
	if was {
		s.ex.domains[domain] = false
	}
	s.ex.Unlock()
	if !was {
		return false
	}

	s.st.Lock()
	s.st.version++
	s.st.Unlock()
	return true
}
