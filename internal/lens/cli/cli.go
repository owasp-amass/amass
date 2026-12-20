// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package cli implements amass lens, amass db and amass review: the
// read-only views of the Asset Database computed in Go, the database-hygiene
// scans that record correction proposals, and the review of those proposals.
// None of them uses a language model.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/amass/v5/internal/export/wordlist"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/tools"
)

// LensDescription, DBDescription and ReviewDescription describe the amass
// lens, amass db and amass review commands.
const (
	LensDescription   = "Read-only views of the Asset Database, from a domain (-d) or an organization (-org): who it is (family, group, affiliation, ids, contacts, accounts, funding, group-funding), what it holds (subdomains, services, web, apps, network, cloud, certs, domains, email, documents, geography), what signals tie to it (related, related-nets), who it relies on (vendors, group-vendors, concentration), what needs fixing (exposure, headers, vulns, dangling, lookalikes, disclosure), what changed (changes), and what an attacker could do with it (attack); report, compare and coverage sum it up; address starts from a street address"
	DBDescription     = "Database hygiene: scan the whole Asset Database for records to correct — duplicate organizations, contradicted legal identities, organizations stored as people (orgs-as-people), people stored as organizations (people-as-orgs), and organizations that are units of a parent (org-units) — and record each fix as a review proposal"
	ExportDescription = "Write what was found as records other systems read: findings and changes for a SIEM, the inventory for an " +
		"asset inventory, how an inventory file differs from it, and what other tools are aimed with: target lists, Nmap XML, a Burp scope, a ZAP context, wordlists, an ATT&CK Navigator layer and a BloodHound graph, and the findings for a pentest report tool (SysReptor, Faraday), and charts of it (PNG, SVG or PDF)"
	ReviewDescription = "Review and apply inferred changes: ownership, merges of duplicates, identity corrections, and inferred relationships (org-units and other correlations)"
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
}

// dbOps are the amass db commands, by name, and the operation that runs each.
// Unlike lenses, these scan the whole Asset Database for records to correct
// and record their findings in the review journal, so they are not read-only
// views and are not lenses.
var dbOps = map[string]string{
	"dup-orgs":       "duplicates",
	"dup-people":     "person-duplicates",
	"identity":       "identity-conflicts",
	"orgs-as-people": "person-named",
	"people-as-orgs": "org-named",
	"org-units":      "org-units",
	"doc-relations":  "doc-relations",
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
// the Asset Database for a proposal a reviewer names; keep-merged-names
// gives merges applied before merges kept every name the names they dropped;
// import-journal moves a file journal into the database's journal, and
// export-journal writes the database's journal to a file it can be imported
// from.
var reviewOps = map[string]string{
	"proposals":         "proposals",
	"approve":           "approve",
	"reject":            "reject",
	"retract":           "retract",
	"signals":           "signals",
	"applied":           "applied",
	"precision":         "signal-precision",
	"migrate-signals":   "migrate-signals",
	"keep-merged-names": "keep-merged-names",
	"import-journal":    "import-journal",
	"export-journal":    "export-journal",
	"lead":              "lead",
	"next":              "next",
}

// LensWorkflow runs amass lens.
func LensWorkflow(_ string, args []string) {
	if err := RunLens(os.Stdin, os.Stdout, os.Stderr, args); err != nil {
		fmt.Fprintln(os.Stderr, "amass lens:", err)
		os.Exit(1)
	}
}

// DBWorkflow runs amass db.
func DBWorkflow(_ string, args []string) {
	if err := RunDB(os.Stdin, os.Stdout, os.Stderr, args); err != nil {
		fmt.Fprintln(os.Stderr, "amass db:", err)
		os.Exit(1)
	}
}

// ReviewWorkflow runs amass review.
func ReviewWorkflow(_ string, args []string) {
	if err := RunReview(os.Stdin, os.Stdout, os.Stderr, args); err != nil {
		fmt.Fprintln(os.Stderr, "amass review:", err)
		os.Exit(1)
	}
}

// ExportWorkflow runs amass export.
func ExportWorkflow(_ string, args []string) {
	if err := RunExport(os.Stdin, os.Stdout, os.Stderr, args); err != nil {
		fmt.Fprintln(os.Stderr, "amass export:", err)
		os.Exit(1)
	}
}

// RunExport runs one export: amass export <kind> [flags].
func RunExport(in io.Reader, out, errout io.Writer, args []string) error {
	return runGroup("export", exportOps, in, out, errout, args)
}

// RunLens runs one lens: amass lens <name> [flags].
func RunLens(in io.Reader, out, errout io.Writer, args []string) error {
	return runGroup("lens", lensOps, in, out, errout, args)
}

// RunDB runs one database-hygiene command: amass db <name> [flags].
func RunDB(in io.Reader, out, errout io.Writer, args []string) error {
	return runGroup("db", dbOps, in, out, errout, args)
}

// RunReview runs one review command: amass review <name> [flags].
func RunReview(in io.Reader, out, errout io.Writer, args []string) error {
	return runGroup("review", reviewOps, in, out, errout, args)
}

// run parses the flags and runs op, the last argument. word is the word
// that followed a review command (takesWord).
func run(group string, in io.Reader, out, errout io.Writer, args []string, word string) error {
	fs := flag.NewFlagSet(group, flag.ContinueOnError)
	fs.SetOutput(errout)
	var dir, configPath, journalPath, outputFormat, domainName, orgName, proposalID, reviewer, since, as string
	var writtenAs string
	var only, pending bool
	var withDomain, withOrg, address string
	var lensAssets, lensReads, ownerSteps, ownerDepth int
	var readStats, fixedHubs bool
	var vulnData, output, sendTo, inventoryPath, columns, retired, readFrom, scanPath string
	var apply, own, proposals, watch bool
	var tlp, include, minSeverity, scopePath, onlyKinds string
	var definition bool
	var pathNumber int
	var chartOpts chartOptions
	var timeout time.Duration
	fs.StringVar(&dir, "dir", "", "Amass data directory")
	fs.StringVar(&configPath, "config", "", "Amass configuration file")
	fs.StringVar(&journalPath, "journal", "",
		"Review journal path (default: the attribution journal, review.jsonl in the output directory)")
	// each group's help names only the formats its commands write
	formatHelp := "Output format: text or json"
	switch group {
	case "review":
		formatHelp += " (signals: text, json or markdown)"
	case "export", "reconcile":
		formatHelp = "Output format: jsonl or csv, jsonl when none is named; inventory also netbox or servicenow, " +
			"the files that system imports, with -o <directory>; a stix bundle and a sarif log are always JSON"
	}
	fs.StringVar(&outputFormat, "format", "text", formatHelp)
	// each group takes the flags its commands read, and no others
	// amass reconcile is amass export reconcile, with only the flags it reads
	exporting := group == "export" || group == "reconcile"
	if group == "lens" || group == "db" || exporting {
		fs.StringVar(&domainName, "domain", "",
			"Enumerated domain the command starts from (related: the domains in scope already, to leave out)")
		fs.StringVar(&domainName, "d", "", "Enumerated domain the command starts from (same as -domain)")
		fs.StringVar(&orgName, "org", "",
			"Organization the command starts from (or use -d for a domain)")
	}
	if group == "lens" {
		fs.StringVar(&since, "since", "",
			"Start of the changes lens window: a date (2026-11-01), an RFC 3339 time, or an age such as 7d or 72h (default 30d)")
		fs.StringVar(&withDomain, "with", "", "Second domain for the compare lens")
		fs.StringVar(&withOrg, "with-org", "", "Second organization for the compare lens")
		fs.IntVar(&pathNumber, "path", 0, "attack: show this path (its number in the listing) in full")
		fs.StringVar(&address, "address", "", "address: the street address, as stored (100 MAIN ST, ANYTOWN, NY "+
			"13500, US) or by its ID")
	}
	if group == "lens" || exporting {
		fs.IntVar(&lensAssets, "max-assets", 0, "Optional limit on the controlled assets a lens follows "+
			"(default: none; a lens reads the whole footprint, bounded by -timeout)")
		fs.IntVar(&lensReads, "max-reads", 0, "Optional limit on the database reads of one lens run (default: none)")
		fs.IntVar(&ownerSteps, "owner-steps", 0, fmt.Sprintf("Assets the search for an asset's owner visits before "+
			"giving up (default: %d)", lens.DefaultOwnerSteps))
		fs.IntVar(&ownerDepth, "owner-depth", 0, fmt.Sprintf("Levels the search for the subject's own owner climbs "+
			"(default: %d)", lens.DefaultOwnerDepth))
		fs.StringVar(&vulnData, "vuln-data", "", "Vulnerability data file the vulns lens reads "+
			"(default from AMASS_VULN_DATA, or vulnerabilities.json in the output directory)")
	}
	if exporting {
		fs.StringVar(&since, "since", "", "changes, reconcile: the time to compare with: a date (2026-11-01), an RFC 3339 "+
			"time, or an age such as 7d or 72h (default 30d); reconcile also takes all, for everything stored; "+
			"targets, nmap, bloodhound: a service last seen before it is left out (default 30d; all keeps every service)")
		fs.StringVar(&inventoryPath, "inventory", "", "reconcile: the inventory file to compare with what Amass holds "+
			"(CSV with a header row, or JSON); or read one with -from")
		fs.StringVar(&columns, "columns", "", "reconcile: the inventory's columns, when their headers are not "+
			"recognized: what each holds, =, and its header, such as name=Host,owner=Dept (what a column can hold: "+
			strings.Join(inventory.Roles(), ", ")+")")
		fs.StringVar(&retired, "retired", "", "reconcile: the statuses that say an asset is out of use, separated by "+
			"commas (default: "+strings.Join(inventory.DefaultRetired, ",")+")")
		fs.StringVar(&output, "o", "", "File the records are written to (default: standard output); chart: "+
			"its format is the file's extension (.png, .svg or .pdf), and with none a PNG goes to standard output")
		fs.StringVar(&readFrom, "from", "", "reconcile: read the inventory from a system or an account in place "+
			"of a file: "+strings.Join(sourceNames(), ", "))
		fs.StringVar(&scanPath, "scan", "", "reconcile: compare with what a scan reached, from its results: "+
			"Nuclei's JSON Lines, a Greenbone or OpenVAS XML report, or a Nessus file")
	}
	if group == "reconcile" {
		fs.StringVar(&sendTo, "to", "", "System the differences are sent to: "+strings.Join(export.Destinations(), ", "))
	}
	if group == "export" {
		chartFlags(fs, &chartOpts)
		fs.StringVar(&sendTo, "to", "", "System the records are sent to: "+strings.Join(export.Destinations(), ", ")+
			" (where it is comes from options.export in the configuration, its token or key from amass secrets); "+
			"inventory also takes "+strings.Join(systemNames(), " or ")+", which shows what that system lacks and "+
			"creates it only with -apply; stix takes "+taxii.Name+", a TAXII server's collection, or "+opencti.Name+
			", an OpenCTI platform; misp takes "+misp.Name+", a MISP instance; sarif "+
			defectdojo.Name+", alerts one or more of "+strings.Join(alertNames(), ", ")+" separated by commas, tickets "+
			strings.Join(ticketNames(), ", ")+", and "+strings.Join(reportNames(), ", ")+" the tool itself, which "+
			"is given the findings only with -apply")
		fs.BoolVar(&apply, "apply", false, "inventory -to a system: create there what it lacks; alerts: send them; "+
			"tickets: create and comment on them; sysreptor, faraday -to the tool: give it the findings "+
			"(without it, only what would be done is shown)")
		fs.StringVar(&minSeverity, "min-severity", "", "alerts, tickets, sysreptor, faraday: the least severe finding "+
			"sent, ticketed or written: high, medium, low or info (default "+alert.DefaultSeverity+"; a report tool: info)")
		fs.StringVar(&onlyKinds, "kinds", "", "alerts: send only the findings of these kinds, separated by "+
			"commas, whatever their severity unless -min-severity is given too (such as declared_subprocessor)")
		fs.BoolVar(&watch, "watch", false, "run: keep running, and do the deliveries for each domain of every "+
			"enumeration that finishes from now on (its place is kept in "+watchStateFile+" beside the review journal)")
		fs.BoolVar(&proposals, "proposals", false, "alerts: tell of the proposals newly awaiting review, most "+
			"pressing first, in place of a subject's findings (-min-severity default low)")
		fs.StringVar(&tlp, "tlp", "", "stix, misp: the sharing mark every object, or the event, carries: "+
			strings.Join(stix.TLPNames(), ", ")+" (default "+stix.DefaultTLP+")")
		fs.StringVar(&include, "include", "", "stix, misp: what the bundle or the event holds: "+
			strings.Join(stix.Includes(), ", ")+
			" (default "+stix.IncludeAll+"); targets: what the list holds, separated by commas: "+
			strings.Join(targets.Kinds(), ", ")+" (default "+targets.Names+"); burp, zap: "+targets.Names+", "+
			targets.Addresses+"; bloodhound: "+strings.Join(bloodhound.Includes(), ", ")+"; wordlist: "+
			strings.Join(wordlist.Includes(), ", ")+" (default "+wordlist.Labels+")")
		fs.StringVar(&scopePath, "scope", "", "targets, nmap, burp, zap, wordlist, navigator, bloodhound, sysreptor, faraday: the engagement's scope file, which "+
			"says what a test may touch and when; only what it allows is written (default: the file "+
			"options.export.scope names)")
		fs.BoolVar(&definition, "definition", false, "bloodhound: write the extension definition BloodHound needs "+
			"to find paths through the graphs, in place of a graph; it is the same for every subject")
		fs.BoolVar(&own, "own", false, "targets, nmap, burp, zap, bloodhound: leave out an address a name points at that the "+
			"subject does not hold, such as a provider's")
	}
	if group == "review" {
		fs.StringVar(&reviewer, "reviewer", "", "Name recorded with an approve, reject or retract decision")
		fs.StringVar(&as, "as", "", "What an approved name proposal (nk-...) names: person or organization")
		fs.StringVar(&writtenAs, "name", "", "With -as person: how the person's name is written, for a name the rules "+
			"cannot split into a given and a family name (\"GerryGall\" as \"Gerry Gall\"); only spaces and "+
			"punctuation may differ")
		fs.BoolVar(&only, "only", false, "Approve or reject just this name proposal (nk-...), not every pending one "+
			"of the same name in the same field; or approve just this merge (dup-...), not the institution's other "+
			"pending merges")
		fs.StringVar(&output, "output", "", "File export-journal writes the review journal to")
		fs.BoolVar(&pending, "pending", false, "proposals: only those awaiting a decision, the most pressing first")
	}
	fs.BoolVar(&readStats, "read-stats", false,
		"Print the database reads the run made and their time to standard error")
	fs.BoolVar(&fixedHubs, "fixed-hubs", false, "Use the fixed hub limits in signals.json, not the limits the "+
		"database's data derives (as options.hubs.derive false does)")
	fs.DurationVar(&timeout, "timeout", 8*time.Minute,
		"Maximum time for one run (default from AMASS_LLM_INVESTIGATION_TIMEOUT, the limit amass ai also uses)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		if group == "reconcile" {
			return fmt.Errorf("usage: amass reconcile [flags]; unexpected arguments %v", fs.Args()[:fs.NArg()-1])
		}
		return fmt.Errorf("usage: amass %s <name> [flags]; unexpected arguments %v", group, fs.Args())
	}
	// a text report prints stored text, without the control characters it
	// may hold (plainWriter); a JSON encoder escapes them itself
	errout = &plainWriter{w: errout}
	// an export's records are another program's to read: text is escaped
	// as its format says, and jsonl is its format unless one is named
	if exporting {
		named := false
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "format" })
		if !named {
			outputFormat = export.FormatJSONL
			if fs.Arg(0) == "export-check" {
				outputFormat = "text"
			}
		}
	} else if outputFormat != "json" {
		out = &plainWriter{w: out}
	}

	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "timeout" })
	if v, ok := os.LookupEnv("AMASS_LLM_INVESTIGATION_TIMEOUT"); ok && !explicit {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("AMASS_LLM_INVESTIGATION_TIMEOUT: %w", err)
		}

		timeout = d
	}
	if timeout <= 0 || timeout > 2*time.Hour {
		return errors.New("investigation timeout must be between 0 and 2h")
	}

	format := outputFormat
	operation := fs.Arg(0)
	if operation != "signals" {
		proposalID = word
	}

	cfg := config.NewConfig()
	if err := config.AcquireConfig(dir, configPath, cfg); err != nil && configPath != "" {
		return fmt.Errorf("load Amass config: %w", err)
	}
	// The review journal defaults to the one automatic attribution uses.
	if journalPath == "" {
		_, path, err := cfg.AIAttribution(os.LookupEnv)
		if err != nil {
			return err
		}

		journalPath = path
	}

	// These read and append to the journal only.
	if operation == "signals" {
		switch word {
		case "", "ownership":
			return listSignals(format, true, out)
		case "duplicates":
			return listDuplicateSignals(format, true, out)
		case "domains":
			return listHorizontalSignals(format, true, out)
		case "nets":
			return listInfrastructureSignals(format, true, out)
		}
		return fmt.Errorf("unknown signals %q: use %s", word, signalKinds)
	}

	// the definition is the same for every subject: no database is read
	if definition {
		return writeDefinition(operation, domainName, orgName, output, out)
	}
	repo := tools.OpenGraphDatabase(cfg)
	if repo == nil {
		return errors.New("unable to open OAM database")
	}

	defer func() { _ = repo.Close() }()
	g := oamrepo.New(repo, cfg)
	g.FixedHubs = g.FixedHubs || fixedHubs
	if readStats {
		g.Stats = &oamrepo.ReadStats{}
		start := time.Now()
		defer func() {
			_, _ = fmt.Fprintf(errout, "\nDatabase reads (%s elapsed):\n", time.Since(start).Round(time.Millisecond))
			g.Stats.Write(errout)
		}()
	}

	limits := lens.LensLimits{MaxAssets: lensAssets, MaxReads: lensReads, OwnerSteps: ownerSteps,
		OwnerDepth: ownerDepth}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// the journal is kept in the database when it keeps one
	j := review.OpenJournal(journalPath, repo)
	if operation != "import-journal" && j.FileNotImported() {
		_, _ = fmt.Fprintf(errout, "note: the review journal is kept in the Asset Database; %s has records that "+
			"were never imported and are not read: amass review import-journal -journal %s\n", journalPath,
			journalPath)
	}
	switch operation {
	case "proposals":
		return listReviewProposals(ctx, g, j, format, pending, out)
	case "signal-precision":
		return listSignalPrecision(j, format, out)
	case "migrate-signals":
		return migrateSignals(j, out)
	case "import-journal":
		return importJournal(j, journalPath, out)
	case "export-journal":
		return exportJournal(j, output, out)
	case "reject":
		if only {
			text, err := Decide(ctx, g, j, operation, proposalID, "", reviewer, true)
			if _, werr := fmt.Fprint(out, text); err == nil {
				err = werr
			}
			return err
		}
		return rejectProposal(j, proposalID, reviewer, out)
	case DecisionApprove, DecisionRetract:
		text, err := DecideNamed(ctx, g, j, operation, proposalID, as, writtenAs, reviewer, only)
		if _, werr := fmt.Fprint(out, text); err == nil {
			err = werr
		}
		return err
	case "keep-merged-names":
		return keepMergedNames(ctx, g, j, out)
	case "duplicates":
		return listDuplicates(ctx, g, j, format, true, out, errout)
	case "person-duplicates":
		return listPersonDuplicates(ctx, g, j, format, true, out, errout)
	case "identity-conflicts":
		return listIdentityConflicts(ctx, g, j, format, true, out, errout)
	case "person-named":
		return listPersonNamed(ctx, g, j, format, true, out, errout)
	case "org-named":
		return listOrgNamed(ctx, g, j, format, true, out, errout)
	case "org-units":
		return listOrgUnits(ctx, g, j, format, true, out, errout)
	case "doc-relations":
		return listDocRelations(ctx, g, domainName, orgName, j, format, out, errout)
	case "at-address":
		return listAtAddress(ctx, g, address, format, out)
	case "vendors":
		return listVendors(ctx, g, domainName, orgName, limits, format, true, out)
	case "family":
		domain, err := familyDomain(ctx, g, domainName, orgName)
		if err != nil {
			return err
		}
		return listFamily(ctx, g, domain, j, format, true, out, errout)
	case "org-group":
		return listGroup(ctx, g, domainName, orgName, format, true, out)
	case "group-vendors":
		return listGroupVendors(ctx, g, domainName, orgName, limits, format, true, out)
	case "related-domains":
		return listRelatedDomains(lens.WithUnvetted(ctx, j.UnvettedDomains()), g, domainName, orgName, format, out)
	case "related-infrastructure":
		return listRelatedInfrastructure(ctx, g, domainName, orgName, format, out)
	case "accounts":
		return listAccounts(ctx, g, domainName, orgName, j, format, out, errout)
	case "export-check":
		return runCheck(ctx, cfg, repo, sendTo, format, out)
	case "export-run":
		if sendTo != "" || output != "" || inventoryPath != "" || readFrom != "" || scanPath != "" || scopePath != "" {
			return errors.New("amass export run delivers what options.export.run names: -to, -o, -inventory, " +
				"-from, -scan and -scope are for the exports run alone")
		}
		useVulnData(vulnData)
		r := &exportRunner{cfg: cfg, repo: repo, lookup: os.LookupEnv, environ: os.Environ(), out: out,
			errout: errout, base: exportRequest{domain: domainName, org: orgName, since: since, limits: limits,
				minSeverity: minSeverity, kinds: splitKinds(onlyKinds), memory: alertMemoryPath(journalPath),
				apply: apply, journal: j},
			run: func(ctx context.Context, req exportRequest, d delivery) error { return runExport(ctx, g, req, d) }}
		if watch {
			return watchExports(cfg, g, j, r, journalPath, timeout, domainName != "" || orgName != "")
		}
		if domainName == "" && orgName == "" {
			return errors.New("amass export run needs -d or -org, or -watch to deliver for each enumeration that " +
				"finishes")
		}
		return r.runAll(lens.WithUnvetted(lens.WithAdmitted(ctx, j.AdmittedDomains()), j.UnvettedDomains()))
	case "export-chart":
		return drawChart(lens.WithUnvetted(lens.WithAdmitted(ctx, j.AdmittedDomains()), j.UnvettedDomains()),
			g, domainName, orgName, limits, chartOpts, output, out)
	case "export-findings", "export-changes", "export-inventory", "export-reconcile", "export-stix", "export-misp",
		"export-sarif",
		"export-alerts", "export-tickets", "export-targets", "export-nmap", "export-burp", "export-zap",
		"export-navigator", "export-bloodhound", "export-sysreptor", "export-faraday",
		"export-wordlist":
		// a system that is not set up is refused before the database is read
		d := delivery{format: format, path: output, to: sendTo, out: out, errout: errout}
		req := exportRequest{operation: operation, domain: domainName, org: orgName, since: since, limits: limits,
			inventory: inventoryPath, columns: columns, retired: retired, from: strings.ToLower(readFrom), apply: apply,
			scan: scanPath, tlp: tlp, include: include, minSeverity: minSeverity, kinds: splitKinds(onlyKinds),
			memory: alertMemoryPath(journalPath), scopePath: scopePath, own: own, proposals: proposals, journal: j}
		if err := connectExport(&req, &d, cfg, repo, os.LookupEnv, os.Environ()); err != nil {
			return err
		}
		useVulnData(vulnData)
		return runExport(lens.WithUnvetted(lens.WithAdmitted(ctx, j.AdmittedDomains()), j.UnvettedDomains()), g, req, d)
	case "attack-paths":
		useVulnData(vulnData)
		return listAttackPaths(lens.WithUnvetted(lens.WithAdmitted(ctx, j.AdmittedDomains()), j.UnvettedDomains()),
			g, domainName, orgName, limits, pathNumber, format, out)
	case "applied":
		return listApplied(j, format, out)
	case "next":
		return reviewNext(j, StoredIn(context.Background(), g), reviewer, decideWith(g, j, reviewer, timeout), in, out)
	case "lead":
		if proposalID == "" {
			return errors.New("usage: amass review lead <the document lead's ID> (doclead:<run>:<entity>)")
		}
		text, err := LeadFootprintText(j, proposalID, func(id string) (graph.Asset, bool) {
			a, err := g.GetAsset(ctx, id)
			return a, err == nil
		})
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, text)
		return err
	}

	if l, ok := lens.SubjectLensNamed(operation); ok {
		useVulnData(vulnData)
		root, err := groupRoot(ctx, g, domainName, orgName)
		if err != nil {
			return err
		}

		opts := lens.Options{Limits: limits}
		if opts.Since, err = parseSince(since, time.Now()); err != nil {
			return err
		}
		if l.NeedsOther {
			if withDomain == "" && withOrg == "" {
				return fmt.Errorf("the %s lens needs a second subject: -with <domain> or -with-org <name>", l.Command)
			}
			if opts.Other, err = groupRoot(ctx, g, withDomain, withOrg); err != nil {
				return err
			}
		}

		// the domains the journal admitted for the organization are its own
		r, err := l.Find(lens.WithUnvetted(lens.WithAdmitted(ctx, j.AdmittedDomains()), j.UnvettedDomains()), g,
			oamrepo.Catalog{}, root, opts)
		if err != nil {
			return err
		}
		switch format {
		case "text":
			_, err := fmt.Fprint(out, r.Text())
			return err
		case "json":
			return writeJSON(out, r)
		}

		return fmt.Errorf("%s format %q: use text or json", l.Command, format)
	}

	return fmt.Errorf("unknown operation %q", operation)
}
