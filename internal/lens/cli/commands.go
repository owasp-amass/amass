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
	"family":        "Organizations tied to a domain (or an organization's website), how each relates to its main one, and their networks and domains",
	"group":         "The corporate group of an organization",
	"group-vendors": "The vendors across an organization's corporate group",
	"vendors":       "The vendors a domain's or an organization's records reveal, and those its own pages declare",
	"related":       "Domains signals tie to an organization (horizontal correlation)",
	"related-nets":  "Netblocks and autonomous systems signals tie to an organization",
	"attack":        "What an attacker could do with what was found, step by step (a plan only)",
	"compare":       "Compare two subjects: what they share and what sets them apart (-with or -with-org)",
	"address":       "What is at a street address: its position, the organizations listed at it, who listed each, and their websites (-address)",
	// db
	"dup-orgs":       "Find organizations stored more than once, and propose merges",
	"dup-people":     "Find people stored more than once, and propose merges",
	"identity":       "Find contradicted legal identities, and propose corrections",
	"orgs-as-people": "Find organizations stored as people: a person record under an organization's name",
	"people-as-orgs": "Find people stored as organizations",
	"org-units":      "Find organizations that are units of a parent",
	"doc-relations":  "Find the relationships documents state",
	// review
	"proposals":         "List the proposals and their status; -pending for what awaits a decision, most pressing first",
	"approve":           "Approve a proposal: amass review approve <ID>",
	"reject":            "Reject a proposal: amass review reject <ID>",
	"retract":           "Undo an approved proposal: amass review retract <ID>",
	"signals":           "Document the signals: ownership (when none is named), duplicates, domains or nets",
	"applied":           "List what the AI applied or rejected on its own",
	"precision":         "How often each signal's proposals were approved",
	"migrate-signals":   "Rename old signal IDs in the review journal",
	"keep-merged-names": "Give earlier merges the names they dropped",
	"import-journal":    "Move a file review journal into the database's journal",
	"export-journal":    "Write the database's review journal to a file (-output)",
	"lead":              "Show a document lead and what it led to: amass review lead <ID>",
	"next":              "Step through what awaits a decision, most pressing first: approve, reject or skip each",
}

// exportHelp says what each amass export command writes. An export can
// have a lens's name (changes), so its help is kept apart.
var exportHelp = map[string]string{
	"findings": "The findings of a domain or an organization, one record for each asset: JSON Lines or CSV, for a SIEM",
	"inventory": "The assets of a domain or an organization as an asset inventory lists them, one record for each: " +
		"names, addresses, networks, domains, certificates, services and more",
	"reconcile": "How an inventory file (-inventory) or a system (-from) differs from what Amass holds: what it does " +
		"not list, what Amass has not seen, and where the two disagree (the same as amass reconcile)",
	"run": "Every delivery options.export.run names for a domain or an organization, one after another: findings " +
		"and changes to a SIEM, bundles and events to their platforms, tickets, and alerts last; with -apply it " +
		"delivers, and without it shows what each would do; a delivery that fails is named and the rest are done; " +
		"with -watch it keeps running and delivers for each domain of every enumeration that finishes",
	"alerts": "The findings of a domain or an organization that a chat channel, a paging service, Splunk SOAR or " +
		"a signed webhook was not told of before, sent there with -to slack, teams, pagerduty, soar or webhook (or " +
		"several: slack,soar) and -apply; without -apply, what would be sent",
	"tickets": "A ticket for each kind of finding of a domain or an organization, kept in Jira, ServiceNow, GitHub " +
		"or GitLab with -to jira, servicenow, github or gitlab: created and commented on with -apply; without it, " +
		"what would be done",
	"sarif": "The findings of a domain or an organization as one SARIF 2.1.0 log, for a vulnerability management " +
		"tool: to a file, or into DefectDojo with -to defectdojo",
	"stix": "The assets and the findings of a domain or an organization as one STIX 2.1 bundle, for a threat " +
		"intelligence platform: to a file, to a TAXII server with -to taxii, or into OpenCTI with -to opencti",
	"check": "Whether each system exports send to or read from is set up: its settings and stored secrets, and, " +
		"for one that can be asked without being sent to, whether it answers and takes them; -to names one or " +
		"several. It sends and changes nothing",
	"misp": "The assets and the findings of a domain or an organization as one MISP event: to a file, or into MISP " +
		"with -to misp, where the subject's event is created once and updated every run after; nothing is marked " +
		"for detection, and the event is not published",
	"targets": "The names of a domain or an organization, a line each, to aim another tool with; -include lists " +
		"addresses, networks, urls or services (host:port) instead, and -scope holds the list to an engagement's " +
		"scope file",
	"nmap": "The services of a domain or an organization as Nmap XML, for the tools that import it: each under the " +
		"addresses it is reached at, open when Amass last saw it (-since), and held to -scope",
	"burp": "The names of a domain or an organization as a Burp Suite target scope, a settings file Burp loads; " +
		"-include adds addresses, and the out entries of -scope are its exclude rules",
	"zap": "The names of a domain or an organization as a ZAP context file; -include adds addresses, and the out " +
		"entries of -scope are what it excludes",
	"navigator": "The findings of a domain or an organization as a layer of the MITRE ATT&CK Navigator: the " +
		"techniques that what was found opens up, each scored by its most severe finding, and held to -scope",
	"bloodhound": "The assets and the findings of a domain or an organization as a graph BloodHound ingests: " +
		"names, addresses, networks and services with how they connect, each finding on its asset, held to -scope",
	"sysreptor": "The findings of a domain or an organization as SysReptor takes them, one for each kind of finding " +
		"with the assets it affects: the file reptor finding reads, or with -to sysreptor into a project, which gets " +
		"what it lacks with -apply; held to -scope",
	"chart": "A picture of a domain's or an organization's numbers, as PNG, SVG or PDF: its assets by type, " +
		"services by port or software, certificate findings, reliance on one provider, or changes",
	"wordlist": "Words a domain or an organization uses, a word to a line, the most used first, for the tools that " +
		"guess: the labels of its names, or with -include paths the segments of its web addresses' paths; held to " +
		"-scope, and never a word that may name a person",
	"faraday": "The findings of a domain or an organization as Faraday holds them, each a vulnerability of the host " +
		"or the service it is about: the CSV Faraday imports, or with -to faraday into a workspace, which is given " +
		"them with -apply; held to -scope",
	"changes": "What appeared and what went quiet in a domain or an organization since a time (-since), one record " +
		"for each asset, relation and changed page: JSON Lines or CSV, for a SIEM",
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
