// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// FormatFamilyReport renders a family report for a terminal.
func FormatFamilyReport(r FamilyReport) string {
	var b strings.Builder
	more := ""
	if r.MoreNames {
		more = "; it has more"
	}

	fmt.Fprintf(&b, "Organization family of %s (%d of its names sampled%s, %d reads).", r.Domain, r.SampledNames,
		more, r.Reads)
	if r.Truncated {
		fmt.Fprintf(&b, " Incomplete: %s.", r.Reason)
	}

	b.WriteString("\n")
	if r.Main == nil {
		b.WriteString("No stored organization is tied to the domain.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "Main organization: %s [%s]\n", graph.AssetLabel(*r.Main), r.Main.ID)
	titles := map[string]string{FamilySame: "Same institution", FamilyDepartment: "Departments",
		FamilyAffiliate: "Affiliates", FamilyOther: "Other organizations on its assets (providers and vendors)"}
	last := ""
	for _, m := range r.Members {
		if m.Relation != last {
			fmt.Fprintf(&b, "\n%s:\n", titles[m.Relation])
			last = m.Relation
		}

		fmt.Fprintf(&b, "  %s [%s]\n", graph.AssetLabel(m.Organization), m.Organization.ID)
		for _, e := range m.Evidence {
			fmt.Fprintf(&b, "    - %s\n", e)
		}
	}

	if len(r.Networks) > 0 {
		b.WriteString("\nNetworks serving its names:\n")
		for _, n := range r.Networks {
			kind := "provider"
			if n.Dedicated {
				kind = "the family's"
			}

			holder := n.Holder
			if holder == "" {
				holder = "holder unknown"
			}

			fmt.Fprintf(&b, "  %s (%s): %d of the sampled names, %s, %.0f%% of the names stored for it are the "+
				"domain's\n", n.CIDR, holder, n.Names, kind, n.Share*100)
		}
	}
	if len(r.RelatedDomains) > 0 {
		b.WriteString("\nOther registered domains on the family's networks:\n")
		for _, d := range r.RelatedDomains {
			whose := ""
			switch {
			case d.Own:
				whose = ", the institution's own"
			case d.OwnNetwork:
				whose = ", hosted on the institution's network"
			}

			fmt.Fprintf(&b, "  %s (%d names, %s%s)\n", d.Domain, d.Names, d.CIDR, whose)
		}
	}

	return b.String()
}
