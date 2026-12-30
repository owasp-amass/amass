// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// checkExpiry reports target when its registered domain, outside the
// subject's, has a stored registration that expired or expires soon.
func (s *danglingScan) checkExpiry(from graph.Asset, target string, via []string, role string) error {
	domain := graph.RegisteredDomain(target)
	if domain == "" || s.ownDomains[domain] {
		return nil
	}

	exp, err := s.domainExpiry(domain)
	if err != nil || exp == nil {
		return err
	}

	rules := loadDanglingRules()
	now := danglingNow()
	name := graph.AssetLabel(from)
	if from.Type == "FQDN" {
		name = graph.FQDNName(from)
	}
	switch {
	case exp.Before(now):
		s.add(DanglingFinding{Kind: DanglingExpired, Name: name, NameID: from.ID, Target: target, Via: via,
			Detail: fmt.Sprintf("%s in %s, whose stored registration expired %s; anyone may register it",
				role, domain, exp.Format("2006-01-02"))})
	case rules.ExpiryWarningDays > 0 && exp.Before(now.AddDate(0, 0, rules.ExpiryWarningDays)):
		s.add(DanglingFinding{Kind: DanglingExpiring, Name: name, NameID: from.ID, Target: target, Via: via,
			Detail: fmt.Sprintf("%s in %s, whose stored registration expires %s", role, domain,
				exp.Format("2006-01-02"))})
	}

	return nil
}

// domainExpiry returns the expiry stored in a registered domain's
// registration record, or nil when none is stored.
func (s *danglingScan) domainExpiry(domain string) (*time.Time, error) {
	if exp, ok := s.expiry[domain]; ok {
		return exp, nil
	}
	s.expiry[domain] = nil

	resolver, ok := s.g.(graph.AssetResolver)
	if !ok {
		return nil, nil
	}
	res, err := resolver.ResolveAsset(s.w.ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
	if err != nil || len(res.Candidates) == 0 {
		return nil, nil
	}

	rules := loadDanglingRules()
	steps, err := s.w.steps(res.Candidates[0].Asset)
	if err != nil {
		return nil, err
	}
	for _, st := range steps {
		if !st.forward || st.purpose != rules.RegistrationPurpose {
			continue
		}
		for _, f := range rules.ExpiryFields {
			if t, ok := parseRecordDate(graph.ContentString(st.other, f)); ok {
				s.expiry[domain] = &t
				return &t, nil
			}
		}
	}

	return nil, nil
}

// parseRecordDate reads the dates registration records store.
func parseRecordDate(v string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(v)); err == nil {
			return t, true
		}
	}

	return time.Time{}, false
}
