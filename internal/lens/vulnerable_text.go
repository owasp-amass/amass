// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/vuln"
)

// Text implements Report.
func (r VulnerableReport) Text() string {
	var b strings.Builder
	scope := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		scope += " and " + strings.Join(r.Owners, ", ")
	}

	kev := 0
	for _, s := range r.Software {
		if s.KEV > 0 {
			kev++
		}
	}

	fmt.Fprintf(&b, "Vulnerable software of %s: %d identified version(s) with CVEs, %d with known exploited ones, "+
		"from %d service(s) (%d reads).\n", scope, len(r.Software), kev, r.Services, r.Reads)
	if n := r.FactCounts(); n["kev"]+n["cve"] > 0 {
		fmt.Fprintf(&b, "Different CVEs, however many versions have each: %d, %d of them known exploited.\n",
			n["kev"]+n["cve"], n["kev"])
	}
	if r.UpdatedAt.IsZero() {
		fmt.Fprintf(&b, "\nNo vulnerability data at %s: run `amass vuln-update` to fetch it.\n", r.DataPath)
	} else {
		fmt.Fprintf(&b, "Vulnerability data updated %s.\n", r.UpdatedAt.Format(time.DateOnly))
	}

	for _, s := range r.Software {
		where := strings.Join(s.Endpoints[:min(3, len(s.Endpoints))], ", ")
		if len(s.Endpoints) > 3 {
			where += fmt.Sprintf(" and %d more", len(s.Endpoints)-3)
		}

		fmt.Fprintf(&b, "\n%s on %s: %d CVE(s)", s.label(), where, len(s.CVEs)+len(s.Update))
		if s.KEV > 0 {
			fmt.Fprintf(&b, ", %d known exploited", s.KEV)
		}
		if s.UpdateKEV > 0 {
			fmt.Fprintf(&b, ", %d known exploited unless the update is installed", s.UpdateKEV)
		}
		if s.Distro() {
			unlisted := s.unlisted()
			fmt.Fprintf(&b, "; by %s's records, %d open, %d not listed there (matched by version alone), %d fixed "+
				"by an update, and %d more settled (not affected, or fixed in this package)", s.Distribution,
				len(s.CVEs)-unlisted, unlisted, len(s.Update), len(s.Settled))
		}

		b.WriteString("\n")
		if s.DistroNote != "" {
			fmt.Fprintf(&b, "  (%s)\n", s.DistroNote)
		}

		writeMatches(&b, s.CVEs, "  ")
		if len(s.Update) > 0 {
			article := "a"
			if strings.ContainsRune("AEIOU", rune(s.Distribution[0])) {
				article = "an"
			}

			fmt.Fprintf(&b, "  Fixed by %s %s update; these apply only if the host has not installed it:\n",
				article, s.Distribution)
			writeMatches(&b, s.Update, "    ")
		}
	}

	if len(r.Stored) > 0 {
		fmt.Fprintf(&b, "\nStored in the database (%d), as another tool or a contribution recorded them:\n",
			len(r.Stored))
		for _, v := range r.Stored {
			where := v.Asset
			if v.Endpoint != "" && v.AssetID != v.ServiceID {
				where += " on " + v.Endpoint
			} else if v.Endpoint != "" {
				where = v.Endpoint
			}
			line := "  " + v.ID + " on " + where
			if v.Score > 0 {
				line += fmt.Sprintf(" (%.1f %s)", v.Score, v.Severity)
			}
			if v.KEV {
				line += ", known exploited"
			}
			if v.DataSource != "" {
				line += "; stored by " + v.DataSource
			}
			if v.Description != "" {
				line += ": " + v.Description
			}
			b.WriteString(line + "\n")
		}
	}

	if len(r.Clean) > 0 {
		fmt.Fprintf(&b, "\nNo CVEs for: %s\n", strings.Join(r.Clean, ", "))
	}
	if len(r.AllVersions) > 0 {
		b.WriteString("\nNot counted: CVEs NVD lists for every version, with no version range, so they say nothing " +
			"about these versions:\n")
		for _, a := range r.AllVersions {
			fmt.Fprintf(&b, "  %s %s: %s\n", a.Product, a.Version, strings.Join(a.CVEs, ", "))
		}
	}
	if len(r.Unchecked) > 0 {
		b.WriteString("\nNot checked:\n")
		for _, u := range r.Unchecked {
			fmt.Fprintf(&b, "  %s on %d endpoint(s): %s\n", strings.TrimSpace(u.Product+" "+u.Version), u.Endpoints,
				u.Reason)
		}
	}

	b.WriteString("\nMatched by the version in stored headers, banners and asset URLs, and the version a library " +
		"reported in a page a browser ran, and, where the same " +
		"header or banner names a distribution whose security data was read (Debian, Ubuntu, Red Hat), by that " +
		"distribution's own records, since it backports fixes without changing the version. Software can hide " +
		"or fake its version, so confirm with the vendor's advisory. CVE data from the NVD; known exploited " +
		"vulnerabilities from CISA's KEV catalog.")
	if r.Truncated {
		fmt.Fprintf(&b, " Results are partial (%s)%s", r.Reason, partialAdvice(r.Reason))
	}

	b.WriteString("\n")
	return b.String()
}

// Distro reports whether the distribution's data judged the CVEs.
func (s VulnerableSoftware) Distro() bool {
	return s.Distribution != "" && s.DistroNote == ""
}

// writeMatches writes up to vulnerableExamples CVEs, the strongest first.
func writeMatches(b *strings.Builder, matches []vuln.Match, indent string) {
	for i, m := range matches {
		if i == vulnerableExamples {
			fmt.Fprintf(b, "%s... and %d more\n", indent, len(matches)-i)
			break
		}

		fmt.Fprintf(b, "%s%s", indent, m.CVE)
		if m.Score > 0 {
			fmt.Fprintf(b, " %.1f %s", m.Score, m.Severity)
		}
		if m.KEV {
			fmt.Fprintf(b, "; known exploited (CISA KEV since %s): %s", m.KEVAdded, m.KEVName)
		}
		if d := m.Distro; d != nil {
			switch {
			case d.Advisory != "":
				fmt.Fprintf(b, "; fixed by %s", d.Advisory)
			case d.Verdict == vuln.VerdictUpdate && d.Fixed != "":
				fmt.Fprintf(b, "; fixed in %s", d.Fixed)
			case d.Verdict == vuln.VerdictUntracked:
				b.WriteString("; not in the distribution's records")
			}
		}

		fmt.Fprintf(b, " https://nvd.nist.gov/vuln/detail/%s\n", m.CVE)
	}
}
