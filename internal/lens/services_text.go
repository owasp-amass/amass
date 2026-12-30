// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// FormatServicesReport renders the services lens for a terminal.
func FormatServicesReport(r ServicesReport) string {
	var b strings.Builder
	scope := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		scope += " and " + strings.Join(r.Owners, ", ")
	}

	fmt.Fprintf(&b, "Services exposed by %s: %d service(s) on %d host(s), from %d controlled asset(s) (%d reads).\n",
		scope, len(r.Services), r.Hosts, r.Footprint, r.Reads)
	b.WriteString(summarizedNote(r.SummarizedAddresses))
	if len(r.Services) == 0 {
		b.WriteString("No service is stored for its names, addresses or URLs. Services are stored by the HTTP and " +
			"SSH probes during an active enumeration.\n")
		writeBuckets(&b, r.Buckets)
		writeWebApplications(&b, r.Applications)
		writeCrawledSoftware(&b, r.Crawled)
		return b.String()
	}

	counts := func(title string, m map[string]int) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}

		sort.Slice(keys, func(i, j int) bool {
			if m[keys[i]] != m[keys[j]] {
				return m[keys[i]] > m[keys[j]]
			}

			return keys[i] < keys[j]
		})
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
		}

		fmt.Fprintf(&b, "%s: %s\n", title, strings.Join(parts, ", "))
	}
	counts("By type", r.ByType)
	counts("By port", r.ByPort)
	if len(r.ByProduct) > 0 {
		counts("Identified software", r.ByProduct)
	}

	var notes []string
	for _, s := range r.Services {
		where := s.Endpoints[0]
		if len(s.Endpoints) > 1 {
			where += fmt.Sprintf(" and %d more", len(s.Endpoints)-1)
		}
		for _, p := range s.UnusualPorts {
			notes = append(notes, fmt.Sprintf("%s service on unusual port %s (%s)", s.ServiceType, p, where))
		}
		for _, u := range s.Unsupported {
			notes = append(notes, fmt.Sprintf("runs %s (%s)", u, where))
		}
		for _, c := range s.Certificates {
			switch {
			case c.Expired:
				notes = append(notes, fmt.Sprintf("expired certificate for %s since %s (%s)", c.Subject,
					c.NotAfter, where))
			case c.ExpiresSoon:
				notes = append(notes, fmt.Sprintf("certificate for %s expires %s (%s)", c.Subject, c.NotAfter, where))
			}
			if c.SelfIssued {
				notes = append(notes, fmt.Sprintf("self-issued certificate for %s (%s)", c.Subject, where))
			}
		}
	}
	if len(notes) > 0 {
		b.WriteString("\nWhat stands out:\n")
		for _, n := range notes {
			b.WriteString("  " + n + "\n")
		}
	}

	b.WriteString("\nServices:\n")
	for _, s := range r.Services {
		kind := s.ServiceType
		if kind == "" {
			kind = "service"
		}

		fmt.Fprintf(&b, "  %s on %s (%s)", kind, strings.Join(s.Endpoints, ", "), strings.Join(s.Ports, ", "))
		if len(s.Software) > 0 {
			fmt.Fprintf(&b, "; %s", strings.Join(s.Software, "; "))
		}
		if len(s.Identified) > 0 {
			names := make([]string, 0, len(s.Identified))
			for _, p := range s.Identified {
				names = append(names, p.Label())
			}

			fmt.Fprintf(&b, "; runs %s", strings.Join(names, ", "))
		}
		if len(s.Products) > 0 {
			fmt.Fprintf(&b, "; stored products: %s", strings.Join(s.Products, ", "))
		}
		for _, c := range s.Certificates {
			fmt.Fprintf(&b, "; certificate %s", c.Subject)
			if c.Issuer != "" {
				fmt.Fprintf(&b, " from %s", c.Issuer)
			}
			if c.NotAfter != "" {
				fmt.Fprintf(&b, " until %s", c.NotAfter)
			}
		}

		b.WriteString("\n")
	}

	writeBuckets(&b, r.Buckets)
	writeWebApplications(&b, r.Applications)
	writeCrawledSoftware(&b, r.Crawled)
	b.WriteString("These are services stored by past probes, not a live scan. Identified software is read from " +
		"stored headers and banners, which software can hide or fake.")
	if r.Truncated {
		fmt.Fprintf(&b, " Results are partial (%s)%s", r.Reason, partialAdvice(r.Reason))
	}

	b.WriteString("\n")
	return b.String()
}

// writeCrawledSoftware writes the software each host's crawled pages name.
func writeCrawledSoftware(b *strings.Builder, crawled []CrawledSoftware) {
	if len(crawled) == 0 {
		return
	}
	b.WriteString("\nSoftware the crawled pages name:\n")
	for _, c := range crawled {
		labels := make([]string, 0, len(c.Identified))
		for _, p := range c.Identified {
			labels = append(labels, p.Label())
		}
		fmt.Fprintf(b, "  %s: %s (from %d answer(s))", c.Host, strings.Join(labels, ", "), c.Answers)
		for _, u := range c.Unsupported {
			fmt.Fprintf(b, "; %s is no longer supported", strings.TrimSpace(u.Product+" "+u.Version))
		}
		b.WriteString("\n")
	}
}
