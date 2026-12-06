// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A lookalike whose homepage carries the organization's analytics
// identifier, its favicon or its exact page is likely a copy of its site:
// whoever registered the typo copied the pages to pass for it. The
// lookalike collection stores the lookalike's homepage, as the web archive
// keeps it and, in an active run, as it answers, with its fingerprints
// (the URL --domain--> the lookalike, URL --fingerprint--> Identifier). A
// fingerprint Identifier is stored once for its value, so the homepage
// shares one with a page in the subject's footprint when that page also
// carries it.

// cloneKinds are the fingerprints that mark a likely clone. A title is
// shown but is not enough alone: titles are short and copied.
var cloneKinds = []string{fingerprint.AnalyticsID, fingerprint.FaviconMMH3, fingerprint.BodySHA256}

// copyNames say a shared fingerprint in a report.
var copyNames = map[string]string{fingerprint.AnalyticsID: "analytics ID", fingerprint.FaviconMMH3: "favicon",
	fingerprint.BodySHA256: "page content", fingerprint.Title: "title"}

// pageCopies adds to l what the lookalike's homepage u shares with a page
// in the subject's footprint, and marks it a likely clone when that is
// more than a title.
func (s *scope) pageCopies(l *Lookalike, u graph.Asset) error {
	steps, err := s.w.steps(u)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if !st.forward || st.edge.Label != "fingerprint" || st.other.Type != "Identifier" {
			continue
		}
		kind := graph.ContentString(st.other, "id_type")
		name, ok := copyNames[kind]
		if !ok {
			continue
		}
		shared, err := s.carriedByOwn(st.other, u.ID)
		if err != nil {
			return err
		}
		if !shared {
			continue
		}
		if kind == fingerprint.AnalyticsID || kind == fingerprint.Title {
			name += " " + graph.ContentString(st.other, "id")
		}
		graph.AddUnique(&l.Copies, name)
		if slices.Contains(cloneKinds, kind) {
			l.LikelyClone = true
		}
	}
	return nil
}

// carriedByOwn reports whether a page or service of the subject, other than
// the lookalike's own page, carries the fingerprint.
func (s *scope) carriedByOwn(ident graph.Asset, besides string) (bool, error) {
	steps, err := s.w.steps(ident)
	if err != nil {
		return false, err
	}
	for _, st := range steps {
		if st.forward || st.edge.Label != "fingerprint" || st.other.ID == besides {
			continue
		}
		own, err := s.ownCarrier(st.other)
		if err != nil || own {
			return own, err
		}
	}
	return false, nil
}

// ownCarrier reports whether a fingerprint's carrier is the subject's: in
// its footprint, or a service or page of a name or address in it. The
// footprint walk does not follow port and domain edges (they are
// infrastructure), so a service or page hangs off an owned asset without
// being in the footprint itself.
func (s *scope) ownCarrier(c graph.Asset) (bool, error) {
	if _, own := s.owned[c.ID]; own {
		return true, nil
	}
	if c.Type != "Service" && c.Type != "URL" {
		return false, nil
	}
	steps, err := s.w.steps(c)
	if err != nil {
		return false, err
	}
	for _, st := range steps {
		hangs := (!st.forward && st.edge.Label == "port") ||
			(st.forward && c.Type == "URL" && (st.edge.Label == "domain" || st.edge.Label == "ip_address"))
		if !hangs || (st.other.Type != "FQDN" && st.other.Type != "IPAddress") {
			continue
		}
		if _, own := s.owned[st.other.ID]; own {
			return true, nil
		}
	}
	return false, nil
}
