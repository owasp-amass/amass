// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A page can say anything of the organization it belongs to, a registry
// identifier included: schema.org markup on a homepage names a Legal
// Entity Identifier as freely as a name. Such a claim is a lead to the
// registry, which is then asked, and never the registry's word. An
// identity signal one side of which only such a source recorded is marked
// Declared: the pair is still proposed, and waits for a person
// (AutoMergeable).

// SelfDeclaredSources are the sources that record what an organization's
// own page says of it (self_declared_sources in duplicate_signals.json).
func SelfDeclaredSources() []string {
	c, err := loadDuplicateCatalog()
	if err != nil {
		panic(err)
	}
	return c.SelfDeclaredSources
}

// markDeclared sets Declared on each registry identifier signal every way
// of which has a side that only self-declared sources recorded. A side
// whose sources cannot be read is not judged declared.
func (s *dupSearch) markDeclared(signals []GapSignal) {
	sources := SelfDeclaredSources()
	reader, ok := s.graph.(graph.EdgeEvidenceReader)
	if len(sources) == 0 || !ok {
		return
	}
	if s.declared == nil {
		s.declared = map[string]bool{}
	}

	only := func(edge string) bool {
		if v, ok := s.declared[edge]; ok {
			return v
		}
		v := false
		if ev, err := reader.EdgeEvidence(s.ctx, edge, graph.MaxEdgeRead); err == nil {
			for _, e := range ev {
				if e.SourceID == "" {
					continue
				}
				if v = slices.Contains(sources, e.SourceID); !v {
					break
				}
			}
		}
		s.declared[edge] = v
		return v
	}
	side := func(l evidenceLink) bool {
		return len(l.edges) > 0 && !slices.ContainsFunc(l.edges, func(id string) bool { return !only(id) })
	}

	for i, gs := range signals {
		def, ok := DuplicateSignal(gs.Signal)
		if !ok || def.Matcher != matchSharedIdentifier || len(gs.support) == 0 {
			continue
		}
		signals[i].Declared = !slices.ContainsFunc(gs.support, func(way []evidenceLink) bool {
			return !slices.ContainsFunc(way, side)
		})
	}
}
