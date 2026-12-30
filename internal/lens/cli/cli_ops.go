// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// LensDescription, DBDescription and ReviewDescription describe the amass
// lens, amass db and amass review commands.
const (
	LensDescription   = "Views of the Asset Database, from a domain (-d) or an organization (-org): who it is (family, group, affiliation, ids, contacts, accounts, funding, group-funding, mergers), what it holds (subdomains, services, web, apps, network, cloud, certs, domains, email, documents, geography), what signals tie to it (related, related-nets), who it relies on (vendors, group-vendors, concentration), what needs fixing (exposure, headers, vulns, dangling, lookalikes, disclosure), what changed (changes), and what an attacker could do with it (attack); report, compare and coverage sum it up; address starts from a street address, and paths shows how one asset leads to another"
	DBDescription     = "Find stored records to correct, such as duplicates, and propose each fix"
	ExportDescription = "Write findings, inventories, target lists and more for other systems and tools"
	ReviewDescription = "Review and apply inferred changes: ownership, merges, identities, relationships"
)

// lensOps are the amass lens views, by name, and the operation that runs
// each. Lenses read the Asset Database; family also records its findings in
// the review journal.
var lensOps = map[string]string{
	"family":        "family",
	"group":         "org-group",
	"group-vendors": "group-vendors",
	"vendors":       "vendors",
	"related":       "related-domains",
	"related-nets":  "related-infrastructure",
	"attack":        "attack-paths",
	"address":       "at-address",
	"paths":         "paths",
}

// dbOps are the amass db commands, by name, and the operation that runs each.
// Unlike lenses, these scan the whole Asset Database for records to correct
// and record their findings in the review journal, so they are not read-only
// views and are not lenses.
var dbOps = map[string]string{
	"dup-orgs":       "duplicates",
	"dup-people":     "person-duplicates",
	"identity":       "identity-conflicts",
	"orgs-as-people": "org-named",
	"people-as-orgs": "person-named",
	"org-units":      "org-units",
	"doc-relations":  "doc-relations",
	"query-stats":    "query-stats",
}

// exportOps are the amass export commands, by name, and the operation that
// runs each. An export reads the Asset Database and writes records another
// system reads.
var exportOps = map[string]string{
	"findings":   "export-findings",
	"changes":    "export-changes",
	"inventory":  "export-inventory",
	"reconcile":  "export-reconcile",
	"stix":       "export-stix",
	"check":      "export-check",
	"run":        "export-run",
	"misp":       "export-misp",
	"sarif":      "export-sarif",
	"alerts":     "export-alerts",
	"tickets":    "export-tickets",
	"targets":    "export-targets",
	"nmap":       "export-nmap",
	"burp":       "export-burp",
	"zap":        "export-zap",
	"navigator":  "export-navigator",
	"bloodhound": "export-bloodhound",
	"sysreptor":  "export-sysreptor",
	"faraday":    "export-faraday",
	"wordlist":   "export-wordlist",
	"chart":      "export-chart",
}

// The registered subject lenses are amass lens commands too.
func init() {
	for _, l := range lens.SubjectLenses() {
		lensOps[l.Command] = l.Command
	}
}

// reviewOps are the amass review commands. Only approve and retract change
// the Asset Database for a proposal a reviewer names; import-journal moves a
// file journal into the database's journal, and export-journal writes the
// database's journal to a file it can be imported from.
var reviewOps = map[string]string{
	"proposals":      "proposals",
	"approve":        "approve",
	"reject":         "reject",
	"retract":        "retract",
	"signals":        "signals",
	"applied":        "applied",
	"precision":      "signal-precision",
	"import-journal": "import-journal",
	"export-journal": "export-journal",
	"lead":           "lead",
	"next":           "next",
}
