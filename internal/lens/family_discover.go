// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// The search reads outward from the domain: its registration contacts,
// the subjects of certificates for its sampled names and the holders of
// the networks those names resolve into. Only the organizations reached
// are profiled, so the cost follows the domain's records, not the number
// of organizations stored.

// discoverRegistrants profiles the organizations named by the domain's
// registration records.
func (s *familySearch) discoverRegistrants(root graph.Asset) error {
	regs, err := s.dup.edges(root.ID, "out", "registration")
	if err != nil {
		return err
	}
	for _, r := range regs {
		orgs, err := s.recordOrganizations(r.ToID, false, leadStep{from: root, edge: r})
		if err != nil {
			return err
		}
		for _, id := range orgs {
			if err := s.profileOrganization(id); err != nil {
				return err
			}
		}
	}

	return nil
}

// discoverWebsite profiles the organizations that publish the domain as
// their official website. A domain whose registrant is redacted names no
// organization in its registration; its official website still does.
func (s *familySearch) discoverWebsite(root graph.Asset) error {
	for _, t := range WebsiteOrganizations(s.dup.ctx, s.dup.graph, root) {
		if err := s.profileOrganization(t.Org.ID); err != nil {
			return err
		}
		if _, ok := s.profiles[t.Org.ID]; ok && s.websites[t.Org.ID] == "" {
			s.websites[t.Org.ID] = t.URL
		}
	}

	return nil
}

// discoverCertificates profiles the subjects of the certificates whose
// common name is the given name.
func (s *familySearch) discoverCertificates(nameID string) error {
	certs, err := s.dup.edges(nameID, "in", "common_name")
	if err != nil || len(certs) == 0 {
		return err
	}
	name, err := s.dup.asset(nameID)
	if err != nil {
		return err
	}
	for _, c := range certs {
		orgs, err := s.recordOrganizations(c.FromID, true, leadStep{from: name, edge: c})
		if err != nil {
			return err
		}
		for _, id := range orgs {
			if err := s.profileOrganization(id); err != nil {
				return err
			}
		}
	}

	return nil
}
