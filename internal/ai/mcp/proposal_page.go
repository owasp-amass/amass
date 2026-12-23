// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/collect"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
)

// proposalsShown is how many proposals list_proposals shows without a limit,
// and maxProposalsShown the most it shows at once.
const (
	proposalsShown    = 20
	maxProposalsShown = 100
)

// proposalPage is the page list_proposals shows: the proposals raised, or
// the decisions made, during the enumerations of target, or during the run
// runID names, each with the enumeration it came from. A proposal is known
// by the time it was recorded, so one from a run this server did not start
// has no enumeration and is in no target's.
func proposalPage(runs []collect.Run, target, runID string, offset, limit int) (lenscli.ProposalPage, error) {
	if limit <= 0 {
		limit = proposalsShown
	}
	page := lenscli.ProposalPage{Offset: offset, Limit: min(limit, maxProposalsShown),
		Origin: func(at time.Time) string {
			var from []string
			for _, r := range collect.RunsAt(runs, at) {
				from = append(from, fmt.Sprintf("enumeration of %s (%s)", r.Target(), r.ID))
			}
			return strings.Join(from, ", ")
		}}

	var mine func(collect.Run) bool
	switch {
	case target != "" && runID != "":
		return page, errors.New("give target or run_id, not both")
	case target != "":
		page.What = "enumerations of " + target
		mine = func(r collect.Run) bool { return r.Covers(target) }
	case runID != "":
		page.What = "run " + runID
		mine = func(r collect.Run) bool { return r.ID == runID }
	default:
		return page, nil
	}
	if !slices.ContainsFunc(runs, mine) {
		return page, fmt.Errorf("this server started no %s; enumeration_status lists its runs", page.What)
	}
	page.Keep = func(at time.Time) bool { return slices.ContainsFunc(collect.RunsAt(runs, at), mine) }
	return page, nil
}
