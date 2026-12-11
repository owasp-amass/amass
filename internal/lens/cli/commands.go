// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"sort"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// commandHelp says in a line what each amass lens, db and review command
// does, for the shell's completion; a subject lens says it in its own
// Description.
var commandHelp = map[string]string{
	// lens
	"family":                 "Organizations tied to a domain, how each relates to its main one, and their networks and domains",
	"org-group":              "The corporate group of an organization",
	"group-vendors":          "The vendors across an organization's corporate group",
	"vendors":                "The vendors a domain's records reveal",
	"related-domains":        "Domains signals tie to an organization (horizontal correlation)",
	"related-infrastructure": "Netblocks and autonomous systems signals tie to an organization",
	"attack-paths":           "What an attacker could do with what was found, step by step (a plan only)",
	"compare":                "Compare two subjects: what they share and what sets them apart (-with or -with-org)",
	// db
	"duplicates":        "Find organizations stored more than once, and propose merges",
	"person-duplicates": "Find people stored more than once, and propose merges",
	"identity":          "Find contradicted legal identities, and propose corrections",
	"person-named":      "Find people recorded under an organization's name",
	"org-named":         "Find organizations that are really people",
	"org-units":         "Find organizations that are units of a parent",
	"doc-relations":     "Find the relationships documents state",
	// review
	"proposals":              "List the proposals awaiting review",
	"approve":                "Approve a proposal (-proposal)",
	"reject":                 "Reject a proposal (-proposal)",
	"retract":                "Undo an approved proposal (-proposal)",
	"signals":                "Document the ownership signals",
	"duplicate-signals":      "Document the duplicate signals",
	"horizontal-signals":     "Document the related-domain signals",
	"infrastructure-signals": "Document the related-infrastructure signals",
	"applied":                "List what the AI applied or rejected on its own",
	"signal-precision":       "How often each signal's proposals were approved",
	"migrate-signals":        "Rename old signal IDs in the review journal",
	"keep-merged-names":      "Give earlier merges the names they dropped",
	"import-journal":         "Move a file review journal into the database's journal",
	"export-journal":         "Write the database's review journal to a file (-output)",
	"lead":                   "Show a document lead and what it led to (-proposal)",
}

// Commands lists the commands of amass lens, db or review, each with what
// it does.
func Commands(group string) [][2]string {
	var ops map[string]string
	switch group {
	case "lens":
		ops = lensOps
	case "db":
		ops = dbOps
	case "review":
		ops = reviewOps
	default:
		return nil
	}
	var out [][2]string
	for name := range ops {
		help := commandHelp[name]
		if l, ok := lens.SubjectLensNamed(name); ok && help == "" {
			help = l.Description
		}
		out = append(out, [2]string{name, help})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}
