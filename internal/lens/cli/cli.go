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
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/tools"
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
	var paths pathRequest
	var chartOpts chartOptions
	var timeout time.Duration
	fs.StringVar(&dir, "dir", "", "Data directory")
	fs.StringVar(&configPath, "config", "", "Configuration file")
	fs.StringVar(&journalPath, "journal", "", "Review journal file (default: review.jsonl in the output directory)")
	// each group's help names only the formats its commands write
	formatHelp := "Output format: text or json"
	switch group {
	case "export", "reconcile":
		formatHelp = "Output format: jsonl or csv (default jsonl)"
	}
	fs.StringVar(&outputFormat, "format", "text", formatHelp)
	// each group takes the flags its commands read, and no others
	// amass reconcile is amass export reconcile, with only the flags it reads
	exporting := group == "export" || group == "reconcile"
	if group == "lens" || group == "db" || exporting {
		fs.StringVar(&domainName, "domain", "", "Domain to start from")
		fs.StringVar(&domainName, "d", "", "Domain to start from (same as -domain)")
		fs.StringVar(&orgName, "org", "", "Organization to start from (or -d for a domain)")
	}
	if group == "lens" {
		// what these mean to the lenses that read them is in flagHelp
		fs.StringVar(&since, "since", "", "Start of the window")
		fs.StringVar(&withDomain, "with", "", "Second domain to compare with")
		fs.StringVar(&withOrg, "with-org", "", "Second organization to compare with")
		fs.IntVar(&pathNumber, "path", 0, "Show this path in full")
		fs.StringVar(&address, "address", "", "The street address")
		fs.StringVar(&paths.from, "from", "", "Asset to start from")
		fs.StringVar(&paths.to, "to", "", "Asset to reach")
		fs.StringVar(&paths.direction, "direction", "", "Way the relations are followed")
		fs.IntVar(&paths.depth, "depth", 0, "Most relations a path has")
	}
	if group == "lens" || exporting {
		fs.IntVar(&lensAssets, "max-assets", 0, "Most of its assets one run follows (default: no limit but -timeout)")
		fs.IntVar(&lensReads, "max-reads", 0, "Most database reads one run makes (default: no limit)")
		fs.IntVar(&ownerSteps, "holder-steps", 0, fmt.Sprintf("Assets the search for who holds an asset visits "+
			"(default: %d)", lens.DefaultOwnerSteps))
		fs.IntVar(&ownerDepth, "holder-depth", 0, fmt.Sprintf("Levels the search for who holds it climbs "+
			"(default: %d)", lens.DefaultOwnerDepth))
		fs.StringVar(&vulnData, "vuln-data", "", "Vulnerability data file "+
			"(default: AMASS_VULN_DATA, or vulnerabilities.json in the output directory)")
	}
	if exporting {
		// what each of these means to each command is in flagHelp
		fs.StringVar(&since, "since", "", "Time to compare with")
		fs.StringVar(&inventoryPath, "inventory", "", "Inventory file to compare with")
		fs.StringVar(&columns, "columns", "", "What each column holds")
		fs.StringVar(&retired, "retired", "", "Statuses that mean out of use")
		fs.StringVar(&output, "o", "", "File the records are written to (default: standard output)")
		fs.StringVar(&readFrom, "from", "", "Read the inventory from a system or an account")
		fs.StringVar(&scanPath, "scan", "", "Compare with a scan's results")
	}
	if group == "reconcile" {
		fs.StringVar(&sendTo, "to", "", "Where the differences go")
	}
	if group == "export" {
		chartFlags(fs, &chartOpts)
		fs.StringVar(&sendTo, "to", "", "Where the records go")
		fs.BoolVar(&apply, "apply", false, "Do it (without it, what would be done is shown)")
		fs.StringVar(&minSeverity, "min-severity", "", "Least severe finding sent")
		fs.StringVar(&onlyKinds, "kinds", "", "Send only findings of these kinds")
		fs.BoolVar(&watch, "watch", false, "Keep running")
		fs.BoolVar(&proposals, "proposals", false, "Tell of proposals newly awaiting review")
		fs.StringVar(&tlp, "tlp", "", "Sharing mark")
		fs.StringVar(&include, "include", "", "What it holds")
		fs.StringVar(&scopePath, "scope", "", "The engagement's scope file")
		fs.BoolVar(&definition, "definition", false, "Write the extension definition")
		fs.BoolVar(&own, "held-only", false, "Leave out addresses it does not hold")
	}
	if group == "review" {
		// what each of these means to each command is in flagHelp
		fs.StringVar(&reviewer, "reviewer", "", "Name recorded with each decision")
		fs.StringVar(&as, "as", "", "person or organization for a name; else same, part, has_part, subsidiary, has_subsidiary, affiliate")
		fs.StringVar(&writtenAs, "name", "", "How the person's name is written")
		fs.BoolVar(&only, "only", false, "Decide just this proposal")
		fs.StringVar(&output, "output", "", "File the review journal is written to")
		fs.BoolVar(&pending, "pending", false, "Only those awaiting a decision")
	}
	fs.BoolVar(&readStats, "read-stats", false, "Print the database reads made, and their time, to standard error")
	fs.BoolVar(&fixedHubs, "fixed-hubs", false, "Use the fixed hub limits in signals.json, not those the data derives")
	fs.DurationVar(&timeout, "timeout", 8*time.Minute,
		"Longest one run may take (AMASS_LLM_INVESTIGATION_TIMEOUT sets its default, as for amass ai)")
	// -h shows what the command does and only the flags it reads
	fs.Usage = func() { commandUsage(fs, group, args[len(args)-1]) }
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
	if err := config.AcquireIfPresent(dir, configPath, cfg); err != nil {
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
	case "query-stats":
		return printQueryStats(ctx, g, format, out)
	case "at-address":
		return listAtAddress(ctx, g, address, format, out)
	case "paths":
		paths.domain, paths.org = domainName, orgName
		t, err := parseSince(since, time.Now())
		if err != nil {
			return err
		}
		paths.since = t
		return listPaths(ctx, g, paths, format, out)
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
