// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"regexp"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// copyrightWords are the words a banner or page puts around a company's
// name ("Copyright (c) 2026 Example Inc. All rights reserved"), which are
// not part of the name.
var (
	copyrightLead  = regexp.MustCompile(`(?i)^(?:copyright\b|\(c\)|©|\s|,|-|\bc\b|\d{4}(?:\s*-\s*\d{4})?)+`)
	copyrightTrail = regexp.MustCompile(`(?i)[\s,.]*all rights reserved\.?\s*$`)
)

// partyName is the name a vendor is listed by: the stored name with the
// copyright wording around it taken off, or nothing when the name is no
// party's, such as a group a certificate's subject names for an
// orchestrator's machines (system:nodes), which is a role, not a company.
func partyName(name string) string {
	name = strings.TrimSpace(name)
	if strings.Contains(name, ":") && !strings.ContainsAny(name, " ./") {
		return ""
	}
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "copyright") && !strings.HasPrefix(lower, "©") && !strings.HasPrefix(lower, "(c)") {
		return name
	}

	return strings.TrimSpace(copyrightTrail.ReplaceAllString(copyrightLead.ReplaceAllString(name, ""), ""))
}

// domainGroupKey is the shortest key of a vendor named by a domain that
// another of the same kind starts with: intercom.example and
// intercom-attachments-1.example are one party's. Keys this short or
// shorter are never taken as a prefix, since a short label starts too many
// unrelated names.
const domainGroupKey = 5

// mergeDomainVendors folds, within each kind, a vendor named by a domain
// into the vendor named by a shorter domain its key starts with (a
// party's several domains, as a Content-Security-Policy lists them), so
// one party is listed once, by its shortest domain.
func mergeDomainVendors(v vendorSet) {
	type named struct {
		mapKey, key string
		use         *VendorUse
	}
	byKind := map[string][]named{}
	for k, use := range v {
		if use.VendorID == "" && graph.DomainName.MatchString(use.Vendor) {
			byKind[use.Kind] = append(byKind[use.Kind], named{mapKey: k, key: partyKey(use.Vendor), use: use})
		}
	}

	for _, list := range byKind {
		for _, n := range list {
			var into *VendorUse
			for _, m := range list {
				if m.use == n.use || len(m.key) < domainGroupKey || len(m.key) >= len(n.key) ||
					!strings.HasPrefix(n.key, m.key) || v[m.mapKey] == nil {
					continue
				}
				if into == nil || len(m.key) < len(partyKey(into.Vendor)) {
					into = m.use
				}
			}
			if into == nil {
				continue
			}

			for ex := range n.use.seen {
				if !into.seen[ex] {
					into.seen[ex] = true
					into.Assets++
				}
			}
			for _, ex := range n.use.Examples {
				if len(into.Examples) < lensMaxExamples && !slices.Contains(into.Examples, ex) {
					into.Examples = append(into.Examples, ex)
				}
			}
			delete(v, n.mapKey)
		}
	}
}
