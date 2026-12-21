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
	"family":        "Related organizations, how each ties to the main one, and their networks and domains",
	"group":         "The corporate group an organization belongs to",
	"group-vendors": "Vendors across its corporate group",
	"vendors":       "Vendors its records reveal, and those its own pages declare",
	"related":       "Domains that signals tie to an organization (horizontal correlation)",
	"related-nets":  "Netblocks and autonomous systems that signals tie to an organization",
	"attack":        "What an attacker could do with what was found, step by step (a plan only)",
	"compare":       "What two subjects share and what sets them apart (-with or -with-org)",
	"address":       "Organizations at a street address, who listed each, and their websites (-address)",
	// db
	"dup-orgs":       "Organizations stored more than once, with proposed merges",
	"dup-people":     "People stored more than once, with proposed merges",
	"identity":       "Contradicted legal identities, with proposed corrections",
	"orgs-as-people": "Organizations stored as people, with proposed fixes",
	"people-as-orgs": "People stored as organizations, with proposed fixes",
	"org-units":      "Organizations that are units of a parent, with proposed relations",
	"doc-relations":  "Relationships its documents state, with proposed relations",
	"query-stats":    "How the database has been read: table scans, index use, the slowest queries",
	// review
	"proposals":         "Proposals and their status (-pending: what awaits a decision)",
	"approve":           "Approve a proposal: amass review approve <ID>",
	"reject":            "Reject a proposal: amass review reject <ID>",
	"retract":           "Undo an approved proposal: amass review retract <ID>",
	"signals":           "The signals: ownership (when none is named), duplicates, domains or nets",
	"applied":           "What the AI applied or rejected on its own",
	"precision":         "How often each signal's proposals were approved",
	"migrate-signals":   "Rename old signal IDs in the review journal",
	"keep-merged-names": "Give earlier merges the names they dropped",
	"import-journal":    "Move a file review journal into the database's journal",
	"export-journal":    "Write the database's review journal to a file (-output)",
	"lead":              "A document lead and what it led to: amass review lead <ID>",
	"next":              "Step through what awaits a decision, most pressing first",
}

// exportHelp says what each amass export command writes. An export can
// have a lens's name (changes), so its help is kept apart.
var exportHelp = map[string]string{
	"findings":   "Findings, one record per asset, as JSON Lines or CSV for a SIEM",
	"changes":    "What appeared and what went quiet since a time (-since), as JSON Lines or CSV",
	"inventory":  "Assets as an inventory lists them: names, addresses, networks, services and more",
	"reconcile":  "How an inventory (-inventory or -from) differs from what is stored",
	"run":        "Every delivery options.export.run names; -apply delivers, -watch keeps running",
	"alerts":     "New findings for chat, paging, SOAR or a webhook (-to); -apply sends them",
	"tickets":    "A ticket for each kind of finding in Jira, ServiceNow, GitHub or GitLab (-apply)",
	"sarif":      "Findings as a SARIF 2.1.0 log, to a file or into DefectDojo",
	"stix":       "Assets and findings as a STIX 2.1 bundle, to a file, a TAXII server or OpenCTI",
	"check":      "Whether each export system is set up and answers; sends and changes nothing",
	"misp":       "Assets and findings as a MISP event, to a file or into MISP (never published)",
	"targets":    "Names, addresses, networks, URLs or services, a line each, to aim other tools",
	"nmap":       "Services as Nmap XML, for the tools that import it",
	"burp":       "Names as a Burp Suite target scope",
	"zap":        "Names as a ZAP context file",
	"navigator":  "An ATT&CK Navigator layer: the techniques its findings open up",
	"bloodhound": "Assets and findings as a graph BloodHound ingests",
	"sysreptor":  "Findings for SysReptor: the file reptor reads, or into a project (-apply)",
	"faraday":    "Findings for Faraday: the CSV it imports, or into a workspace (-apply)",
	"chart":      "A chart as PNG, SVG or PDF: assets, services, certificates, providers or changes",
	"wordlist":   "Words it uses, most used first, for the tools that guess names or paths",
}

// Commands lists the commands of amass lens, db, review or export, each
// with what it does.
func Commands(group string) [][2]string {
	var ops map[string]string
	switch group {
	case "lens":
		ops = lensOps
	case "db":
		ops = dbOps
	case "review":
		ops = reviewOps
	case "export":
		ops = exportOps
	default:
		return nil
	}
	var out [][2]string
	for name := range ops {
		help := commandHelp[name]
		if group == "export" {
			help = exportHelp[name]
		} else if l, ok := lens.SubjectLensNamed(name); ok && help == "" {
			help = l.Description
		}
		out = append(out, [2]string{name, help})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}
