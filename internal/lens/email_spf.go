// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// spfDNSLookupMechanisms is the RFC 7208 limit on the DNS-lookup mechanisms an
// SPF record may evaluate; beyond it a receiver returns permerror and SPF stops
// protecting the domain.
const spfDNSLookupMechanisms = 10

// spfLookupCount counts the DNS-lookup mechanisms in an SPF record's own terms
// (include, a, mx, ptr, exists and redirect).
func spfLookupCount(record string) int {
	n := 0
	for _, term := range strings.Fields(strings.ToLower(record)) {
		t := strings.TrimLeft(term, "+-~?")
		switch {
		case t == "a" || strings.HasPrefix(t, "a:") || strings.HasPrefix(t, "a/"),
			t == "mx" || strings.HasPrefix(t, "mx:") || strings.HasPrefix(t, "mx/"),
			t == "ptr" || strings.HasPrefix(t, "ptr:"),
			strings.HasPrefix(t, "include:"),
			strings.HasPrefix(t, "exists:"),
			strings.HasPrefix(t, "redirect="):
			n++
		}
	}
	return n
}

// spfTreeMaxNodes bounds the included records one SPF check reads.
const spfTreeMaxNodes = 30

// spfTreeLookups counts the DNS-lookup terms an SPF check of record
// evaluates: its own and, through each include and redirect, those of the SPF
// records stored for the domains they name (the DNS collector stores the
// include tree). A domain whose record is not stored adds only the term that
// names it, and a domain already read is not read again, so the count never
// exceeds what a receiver counts.
func (s *scope) spfTreeLookups(record, prefix string, seen map[string]bool) int {
	n := spfLookupCount(record)
	for _, target := range spfTargets(record) {
		target = strings.ToLower(target)
		if seen[target] || len(seen) > spfTreeMaxNodes {
			continue
		}
		seen[target] = true
		node, ok := s.lookupName(target)
		if !ok {
			continue
		}
		txt, err := graph.TXTValues(s.w.ctx, s.w.graph, node.ID)
		if err != nil {
			continue
		}
		for _, t := range txt {
			if hasPrefixFold(t, prefix) {
				n += s.spfTreeLookups(t, prefix, seen)
				break
			}
		}
	}
	return n
}
