// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"flag"
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/chart"
	"github.com/owasp-amass/amass/v6/internal/export"
	"github.com/owasp-amass/amass/v6/internal/export/alert"
	"github.com/owasp-amass/amass/v6/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v6/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v6/internal/export/faraday"
	"github.com/owasp-amass/amass/v6/internal/export/misp"
	"github.com/owasp-amass/amass/v6/internal/export/opencti"
	"github.com/owasp-amass/amass/v6/internal/export/stix"
	"github.com/owasp-amass/amass/v6/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v6/internal/export/targets"
	"github.com/owasp-amass/amass/v6/internal/export/taxii"
	"github.com/owasp-amass/amass/v6/internal/export/wordlist"
	"github.com/owasp-amass/amass/v6/internal/inventory"
)

// hidden is the help of a flag a command does not read: -h leaves it out,
// though the command still accepts it.
const hidden = ""

// flagHelp is what a flag means to the commands it means something
// particular to, by group, flag and the commands (separated by spaces) the
// help is for; "*" is every other command of the group. A flag a command
// finds no help for here shows the help it was made with. amass reconcile
// reads the export group's.
var flagHelp = map[string]map[string]map[string]string{
	"lens": {
		"domain": {"related": "Domains already in scope, to leave out", "address": hidden},
		"d":      {"related": "Domains already in scope, to leave out (same as -domain)", "address": hidden},
		"org":    {"address": hidden},
		"since": {"changes report": "Start of the window: a date (2026-11-01), an RFC 3339 time or an age " +
			"such as 7d (default 30d)", "paths": "Leave out relations not seen since: a date, an RFC 3339 time or an age such as 30d",
			"*": hidden},
		"with":      {"compare": "Second domain to compare with", "*": hidden},
		"with-org":  {"compare": "Second organization to compare with", "*": hidden},
		"path":      {"attack": "Show this path in full, by its number in the listing", "*": hidden},
		"from":      {"paths": "Any asset to start from instead, such as 192.0.2.10 or AS64496", "*": hidden},
		"to":        {"paths": "Asset to reach (192.0.2.10, \"Example Corp\"), or types of assets (IPAddress,Organization)", "*": hidden},
		"direction": {"paths": "Follow relations only the way they are stored (out) or against it (in); default both", "*": hidden},
		"depth":     {"paths": fmt.Sprintf("Most relations a path has (default %d)", defaultPathDepth), "*": hidden},
		"address":   {"address": "The street address as stored (100 MAIN ST, ANYTOWN, NY 13500, US) or its ID", "*": hidden},
		"vuln-data": {"vulns report attack": "Vulnerability data file (default: AMASS_VULN_DATA, or vulnerabilities.json in the output directory)", "*": hidden},
		// these lenses walk no footprint, so the limits on one mean nothing
		"max-assets":   {"paths address family group related related-nets accounts mergers": hidden},
		"max-reads":    {"paths address family group related related-nets accounts": hidden},
		"holder-steps": {"paths address family group related related-nets accounts mergers": hidden},
		"holder-depth": {"paths address family group related related-nets accounts": hidden},
	},
	"db": {
		"domain": {"doc-relations": "Domain whose published documents are read", "*": hidden},
		"d":      {"doc-relations": "Domain whose published documents are read (same as -domain)", "*": hidden},
		"org":    {"doc-relations": "Organization whose published documents are read (or -d for a domain)", "*": hidden},
	},
	"review": {
		"format":   {"signals": "Output format: text, json or markdown"},
		"as":       {"approve retract": "person or organization for a name; else same, part, has_part, subsidiary, has_subsidiary, affiliate", "*": hidden},
		"name":     {"approve retract": "With -as person: how the name is written if the rules cannot split it (\"GerryGall\" as \"Gerry Gall\")", "*": hidden},
		"under":    {"approve": "Organization a unit is a part of: its name or ID, or new:NAME; an applied unit is moved there", "*": hidden},
		"only":     {"approve reject retract": "Decide just this proposal, not the others pending for the same name or institution", "*": hidden},
		"reviewer": {"approve reject retract next": "Name recorded with each decision", "*": hidden},
		"output":   {"export-journal": "File the review journal is written to", "*": hidden},
		"pending":  {"proposals": "Only those awaiting a decision, the most pressing first", "*": hidden},
	},
	"export": exportFlagHelp(),
}

// exportFlagHelp is the export group's flagHelp: many of its flags mean
// something different to each command, and name the systems and the
// values each takes.
func exportFlagHelp() map[string]map[string]string {
	// the commands that aim another tool, and those that read no subject
	aimed := "targets nmap burp zap wordlist navigator bloodhound sysreptor faraday"
	noSubject := "check"
	return map[string]map[string]string{
		"domain": {noSubject: hidden},
		"d":      {noSubject: hidden},
		"org":    {noSubject: hidden},
		"format": {
			"inventory": "Output format: jsonl or csv, or netbox or servicenow, the files that system imports, " +
				"with -o <directory> (default jsonl)",
			"check": "Output format: text or json (default text)",
			// these write the one format their tool reads
			"stix sarif misp nmap burp zap navigator bloodhound chart": hidden,
		},
		"o": {
			"chart":     "File the chart is written to, as .png, .svg or .pdf (default: a PNG to standard output)",
			"inventory": "File the records are written to, or the directory for -format netbox or servicenow",
			"check run": hidden,
		},
		"to": {
			"findings changes": "Where the records go: " + orList(export.Destinations()) + " (options.export says where)",
			"inventory": "Send to " + orList(export.Destinations()) + ", or show what " + orList(systemNames()) +
				" lacks (-apply adds it)",
			"reconcile": "Where the differences go: " + orList(export.Destinations()),
			"stix":      "Send the bundle to a TAXII collection (" + taxii.Name + ") or OpenCTI (" + opencti.Name + ")",
			"misp":      misp.Name + ": create the event in MISP, or update it",
			"sarif":     defectdojo.Name + ": import the log into DefectDojo",
			"alerts":    "Where alerts go: " + orList(alertNames()) + ", or several separated by commas",
			"tickets":   "Where the tickets are kept: " + orList(ticketNames()),
			"sysreptor": sysreptor.Name + ": write into its project, not a file (-apply gives it the findings)",
			"faraday":   faraday.Name + ": write into its workspace, not a file (-apply gives it the findings)",
			"check":     "Systems to check, separated by commas (default: every one set up)",
			"*":         hidden,
		},
		"apply": {
			"inventory":         "With -to " + orList(systemNames()) + ": create there what it lacks",
			"alerts":            "Send the alerts (without it, what would be sent is shown)",
			"tickets":           "Create and comment on the tickets (without it, what would be done is shown)",
			"sysreptor faraday": "Give the tool the findings (without it, what would be done is shown)",
			"run":               "Deliver (without it, what each delivery would do is shown)",
			"*":                 hidden,
		},
		"min-severity": {
			"alerts tickets run": "Least severe finding sent: high, medium, low or info (default " +
				alert.DefaultSeverity + ")",
			"sysreptor faraday": "Least severe finding written: high, medium, low or info (default info)",
			"*":                 hidden,
		},
		"kinds": {"alerts run": "Send only findings of these kinds, separated by commas, of any severity unless " +
			"-min-severity is given",
			"*": hidden},
		"proposals": {"alerts": "Tell of proposals newly awaiting review, in place of findings (-min-severity default low)", "*": hidden},
		"watch":     {"run": "Keep running, and deliver for each enumeration that finishes", "*": hidden},
		"tlp": {
			"stix": "Sharing mark on every object: " + orList(stix.TLPNames()) + " (default " + stix.DefaultTLP + ")",
			"misp": "Sharing mark on the event: " + orList(stix.TLPNames()) + " (default " + stix.DefaultTLP + ")",
			"*":    hidden,
		},
		"include": {
			"stix": "What the bundle holds: " + orList(stix.Includes()) + " (default " + stix.IncludeAll + ")",
			"misp": "What the event holds: " + orList(stix.Includes()) + " (default " + stix.IncludeAll + ")",
			"targets": "What the list holds, separated by commas: " + strings.Join(targets.Kinds(), ", ") +
				" (default " + targets.Names + ")",
			"burp zap": "What the scope holds, separated by commas: " + targets.Names + ", " + targets.Addresses +
				" (default " + targets.Names + ")",
			"bloodhound": "What the graph holds: " + orList(bloodhound.Includes()),
			"wordlist":   "What the words are: " + orList(wordlist.Includes()) + " (default " + wordlist.Labels + ")",
			"*":          hidden,
		},
		"scope": {aimed: "The engagement's scope file; only what it allows is written (default: options.export.scope)",
			"*": hidden},
		"held-only": {"targets nmap burp zap bloodhound": "Leave out addresses its names point at that it does not hold, " +
			"such as a provider's", "*": hidden},
		"definition": {"bloodhound": "Write the extension definition BloodHound needs, in place of a graph",
			"*": hidden},
		"kind": {"chart": "What is drawn: " + orList(chart.KindNames()), "*": hidden},
		"scheme": {"chart": "Colour scheme, as the explorer's: " + orList(chart.Schemes) + " (default dark)",
			"*": hidden},
		"since": {
			"changes": "Time to compare with: a date (2026-11-01), an RFC 3339 time or an age such as 7d " +
				"(default 30d)",
			"reconcile": "Time to compare with: a date (2026-11-01), an RFC 3339 time, an age such as 7d, or all " +
				"(default 30d)",
			"targets nmap bloodhound": "Leave out services last seen before: a date, an RFC 3339 time or an age " +
				"(default 30d; all keeps all)",
			"run": "For a changes delivery, the time to compare with (default 30d)",
			"*":   hidden,
		},
		"inventory": {"reconcile": "Inventory file to compare with: CSV with a header row, or JSON (or use -from)",
			"*": hidden},
		"columns": {"reconcile": "What each column holds when its header is not recognized, such as " +
			"name=Host,owner=Dept", "*": hidden},
		"retired": {"reconcile": "Statuses that mean out of use, separated by commas (default: " +
			strings.Join(inventory.DefaultRetired, ",") + ")", "*": hidden},
		"from": {"reconcile": "Read the inventory from a system or an account: " + strings.Join(sourceNames(), ", "),
			"*": hidden},
		"scan": {"reconcile": "Compare with a scan's results: Nuclei JSON Lines, Greenbone or OpenVAS XML, " +
			"or a Nessus file", "*": hidden},
		"max-assets":   {noSubject: hidden},
		"max-reads":    {noSubject: hidden},
		"holder-steps": {noSubject: hidden},
		"holder-depth": {noSubject: hidden},
		"vuln-data":    {noSubject: hidden},
	}
}

// orList joins names as a sentence lists them: a, b or c.
func orList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// helpFor is the help a flag shows for a command, and whether it shows.
func helpFor(group, command, name, made string) (string, bool) {
	if group == "reconcile" {
		group = "export"
	}
	other, hasOther := "", false
	for commands, help := range flagHelp[group][name] {
		if commands == "*" {
			other, hasOther = help, true
			continue
		}
		for _, c := range strings.Fields(commands) {
			if c == command {
				return help, help != hidden
			}
		}
	}
	if hasOther {
		return other, other != hidden
	}
	return made, true
}

// commandName is the command an operation runs for, as it is typed.
func commandName(group, operation string) string {
	ops := map[string]map[string]string{"lens": lensOps, "db": dbOps, "review": reviewOps, "export": exportOps,
		"reconcile": exportOps}[group]
	for name, op := range ops {
		if op == operation {
			return name
		}
	}
	return operation
}

// commandUsage prints a command's -h: what it does, then the flags it reads,
// each with what it means to this command.
func commandUsage(fs *flag.FlagSet, group, operation string) {
	w := fs.Output()
	command := commandName(group, operation)
	if group == "reconcile" {
		_, _ = fmt.Fprintf(w, "usage: amass reconcile [flags]\n  %s\n\nflags:\n", ReconcileDescription)
	} else {
		_, _ = fmt.Fprintf(w, "usage: amass %s %s [flags]\n", group, command)
		for _, c := range Commands(group) {
			if c[0] == command {
				_, _ = fmt.Fprintf(w, "  %s\n", c[1])
			}
		}
		_, _ = fmt.Fprint(w, "\nflags:\n")
	}

	view := flag.NewFlagSet(fs.Name(), flag.ContinueOnError)
	view.SetOutput(w)
	fs.VisitAll(func(f *flag.Flag) {
		help, ok := helpFor(group, command, f.Name, f.Usage)
		if !ok {
			return
		}
		view.Var(f.Value, f.Name, help)
		shown := view.Lookup(f.Name)
		shown.DefValue = f.DefValue
		// an export's format is jsonl unless one is named, as its help says
		if f.Name == "format" && (group == "export" || group == "reconcile") {
			shown.DefValue = ""
		}
	})
	view.PrintDefaults()
}
