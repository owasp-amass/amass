// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "github.com/owasp-amass/amass/v5/internal/graph"

// Witnessed is a report that names the stored edges its answer rests on,
// so an answer built from it can cite them.
type Witnessed interface {
	Witnesses() []graph.WitnessEdge
}

// SubjectNames are the names a subject lens's report is about: its root and
// the root's owners, which an answer may name without citing an edge.
func (b lensBase) SubjectNames() []string {
	return append([]string{graph.AssetLabel(b.Root)}, b.Owners...)
}

// FactCounter is a report whose facts do not number what they are about: it
// names only examples of a kind, or one thing in several facts. FactCounts
// says how many there are, by the facts' first word.
type FactCounter interface {
	FactCounts() map[string]int
}

// Briefer is a report with a short form: what it found first, without each
// part's detail.
type Briefer interface {
	Brief() string
}
