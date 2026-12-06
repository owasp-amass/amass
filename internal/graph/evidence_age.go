// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"strings"
	"time"
)

// InferenceSourcePrefix begins the source of every record Amass AI wrote
// on a decision, its own or a person's, and of what assistants contributed
// (ContributionSourcePrefix). Such a record is kept by the decision: no
// collector sees it again, so its last-seen time says nothing of its age.
const InferenceSourcePrefix = "amass-ai"

// IsInferenceSource reports whether a source is a decision or a
// contribution, not a collector's observation.
func IsInferenceSource(source string) bool {
	return strings.HasPrefix(source, InferenceSourcePrefix)
}

// EvidenceAgePolicy is a graph's answer to how the age of evidence is
// weighed (options.evidence_age).
type EvidenceAgePolicy interface {
	// StaleAfter returns how long after a relationship was last seen its
	// source may be seen again before the relationship is stale evidence
	// for the signal, whose catalog entry allows catalogDays. It reports
	// false when such evidence does not go stale.
	StaleAfter(signal string, catalogDays int) (time.Duration, bool)
}

// StaleAfter returns the window after which evidence for the signal is
// stale under g's policy. A graph without the policy applies the catalog's
// days.
func StaleAfter(g Graph, signal string, catalogDays int) (time.Duration, bool) {
	if p, ok := g.(EvidenceAgePolicy); ok {
		return p.StaleAfter(signal, catalogDays)
	}
	return StaleWindow(catalogDays, 1)
}

// StaleWindow is a window of days multiplied by scale. It reports false
// when either is not above 0: the evidence does not go stale.
func StaleWindow(days int, scale float64) (time.Duration, bool) {
	if days <= 0 || scale <= 0 {
		return 0, false
	}
	return time.Duration(float64(days) * scale * float64(24*time.Hour)), true
}
