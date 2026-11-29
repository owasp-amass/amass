// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// The bases of an unclaimed page: the vendor's documentation gives its
// text, or only the product shows it.
const (
	pageDocumented = "documented"
	pageObserved   = "observed"
)

// unclaimedPage is a page a claimable service serves for a name no resource
// holds.
type unclaimedPage struct {
	Pattern string `json:"pattern"`
	Basis   string `json:"basis"`
	Source  string `json:"source"`
	re      *regexp.Regexp
}

func (p *unclaimedPage) compile() error {
	if p.Pattern == "" || p.Source == "" || (p.Basis != pageDocumented && p.Basis != pageObserved) {
		return errors.New("every unclaimed page needs a pattern, a source and a basis (documented or observed)")
	}
	re, err := regexp.Compile(p.Pattern)
	if err != nil {
		return err
	}
	p.re = re
	return nil
}

// confirmedTakeover reports whether the service that an alias of a ends at
// (end) says no resource holds the name: a probe found the object-storage
// bucket behind end missing, or a page the HTTP probes stored for a itself
// is the service's page for an unclaimed name.
func (s *danglingScan) confirmedTakeover(a, end graph.Asset, via []string) (DanglingFinding, bool, error) {
	name, target := graph.FQDNName(a), graph.FQDNName(end)
	f := DanglingFinding{Kind: DanglingConfirmed, Name: name, NameID: a.ID, Target: target, Via: via}

	if prov, _, ok := semantics.MatchBucketHost(target); ok {
		sb, found, err := storedBucket(s.w, end)
		if err != nil {
			return f, false, err
		}
		if found && !bucketExists(sb) {
			f.Service, f.Source = prov.Organization+" bucket", prov.Source
			f.Detail = fmt.Sprintf("alias to the %s bucket %q, which a probe found does not exist (NoSuchBucket); "+
				"anyone can create it and serve content as %s", prov.Organization, target, name)
			return f, true, nil
		}
	}

	svc, ok := claimable(target)
	if !ok || len(svc.UnclaimedPages) == 0 {
		return f, false, nil
	}
	bodies, err := s.storedPages(a)
	if err != nil {
		return f, false, err
	}
	for _, body := range bodies {
		for _, p := range svc.UnclaimedPages {
			m := p.re.FindString(body)
			if m == "" {
				continue
			}
			f.Service, f.Source = svc.Service, p.Source
			f.Detail = fmt.Sprintf("alias to a %s name, and the page stored for %s is the one %s serves for a "+
				"name no resource holds (%q); anyone can claim the name and serve content as %s", svc.Service,
				name, svc.Service, m, name)
			if p.Basis == pageObserved {
				f.Detail += " (the page text is observed from the service, not given in its documentation)"
			}
			return f, true, nil
		}
	}
	return f, false, nil
}

// storedPages are the response bodies the HTTP probes stored for the
// services a name serves.
func (s *danglingScan) storedPages(a graph.Asset) ([]string, error) {
	steps, err := s.w.steps(a)
	if err != nil {
		return nil, err
	}
	types := loadServiceRules().ServiceRelationTypes
	var out []string
	for _, st := range steps {
		if !st.forward || st.other.Type != "Service" || !slices.Contains(types, st.edge.Type) {
			continue
		}
		if body := graph.ContentString(st.other, "output"); body != "" {
			out = append(out, body)
		}
	}
	return out, nil
}
