// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/vuln"
)

const (
	// vulnerableWitnesses is how many of the places a version was
	// identified are cited: as many as its line names.
	vulnerableWitnesses = 3
	// storedVulnWitnesses is how many stored vulnerabilities are cited.
	storedVulnWitnesses = 20
)

// computedEdge is a WitnessEdge for what a lens worked out itself.
func computedEdge(fromType, from, label, toType, to, detail string) graph.WitnessEdge {
	return graph.WitnessEdge{RelationType: graph.ComputedRelation, Label: label, FromID: fromType + ":" + from,
		FromType: fromType, From: from, ToID: toType + ":" + to, ToType: toType, To: to, Detail: detail}
}

// exploited counts the known exploited among matches.
func exploited(matches []vuln.Match) int {
	n := 0
	for _, m := range matches {
		if m.KEV {
			n++
		}
	}
	return n
}

// hostListed reports whether the places a version was identified already
// hold the site's host: a site read by the crawler and by a service probe is
// one place, not two.
func hostListed(places []string, site string) bool {
	host := func(place string) string {
		if u, err := url.Parse(place); err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname())
		}
		if h, _, err := net.SplitHostPort(place); err == nil {
			return strings.ToLower(h)
		}
		return strings.ToLower(place)
	}
	want := host(site)
	return slices.ContainsFunc(places, func(p string) bool { return host(p) == want })
}

// software is the version's name in evidence.
func (s VulnerableSoftware) software() string { return s.Product + " " + s.Version }

// identified notes where the version was identified, for its evidence: the
// stored edges that reach the place, and that the version was read there.
func (s *VulnerableSoftware) identified(fromType, from string, reach []graph.WitnessEdge) {
	if s.places >= vulnerableWitnesses {
		return
	}
	s.places++
	s.witness = append(append(s.witness, reach...),
		computedEdge(fromType, from, "identified", "Software", s.software(), ""))
}

// cited are the CVEs the version's evidence names: those its text lists, and
// every known exploited one.
func (s VulnerableSoftware) cited() []vuln.Match {
	var out []vuln.Match
	for _, list := range [][]vuln.Match{s.CVEs, s.Update} {
		for i, m := range list {
			if i < vulnerableExamples || m.KEV {
				out = append(out, m)
			}
		}
	}
	return out
}

// evidence is where the version was identified and the CVEs it matches,
// each with how it was matched.
func (s VulnerableSoftware) evidence() []graph.WitnessEdge {
	out := slices.Clone(s.witness)
	for _, m := range s.cited() {
		detail := "by version"
		if d := m.Distro; d != nil {
			switch d.Verdict {
			case vuln.VerdictOpen:
				detail = "open in " + s.Distribution + "'s records"
			case vuln.VerdictUpdate:
				detail = "unless " + s.Distribution + "'s update is installed"
			}
		}
		if m.Score > 0 {
			detail += fmt.Sprintf(", CVSS %.1f", m.Score)
		}
		if m.KEV {
			detail += ", known exploited (CISA KEV)"
		}
		out = append(out, computedEdge("Software", s.software(), "affected_by", "Vulnerability", m.CVE, detail))
	}
	return out
}

// Witnesses implements Witnessed: for each version, where it was identified
// and the CVEs it matches, then the vulnerabilities stored on services and
// products.
func (r VulnerableReport) Witnesses() []graph.WitnessEdge {
	var out []graph.WitnessEdge
	for _, s := range r.Software {
		out = append(out, s.evidence()...)
	}
	for _, v := range r.Stored[:min(len(r.Stored), storedVulnWitnesses)] {
		out = append(out, graph.WitnessEdge{Label: "vulnerability", RelationType: "property", FromID: v.AssetID,
			FromType: v.AssetType, From: v.Asset, ToID: "Vulnerability:" + v.ID, ToType: "Vulnerability", To: v.ID,
			Detail: v.DataSource})
	}
	return out
}

// SubjectNames are the names the report is about, which an answer may name
// without citing an edge.
func (r VulnerableReport) SubjectNames() []string {
	return append([]string{graph.AssetLabel(r.Root)}, r.Owners...)
}
