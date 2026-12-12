// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"fmt"
	"sort"
	"strings"
)

// severities are the severities of a finding, most severe first.
var severities = []string{SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// severityRank is a severity's place in severities; one that is not a
// severity comes last.
func severityRank(severity string) int {
	for i, s := range severities {
		if s == severity {
			return i
		}
	}
	return len(severities)
}

// MostSevere returns the findings at least as severe as least (every finding
// when least is empty), most severe first and otherwise in the order given.
func MostSevere(findings []Finding, least string) ([]Finding, error) {
	limit := len(severities) - 1
	if least = strings.ToLower(strings.TrimSpace(least)); least != "" {
		if limit = severityRank(least); limit == len(severities) {
			return nil, fmt.Errorf("severity %q: use %s", least, strings.Join(severities, ", "))
		}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if severityRank(f.Severity) <= limit {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return severityRank(out[i].Severity) < severityRank(out[j].Severity) })
	return out, nil
}
