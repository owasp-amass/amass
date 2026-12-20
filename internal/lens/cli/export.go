// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/asset-db/repository"
)

// recordSender sends records to another system and reports how many it
// took (export.Sender).
type recordSender interface {
	Send(ctx context.Context, records []export.Record) (int, error)
}

// exportSender makes the sender for the system -to names, from where the
// configuration says the system is (options.export.<system>) and its token
// or key: in the export credential set of the database's encrypted store,
// or else in the environment. Neither is read from a flag, so that no
// secret is left in a shell's history.
func exportSender(cfg *config.Config, repo repository.Repository, to string, lookup func(string) (string, bool),
	environ []string) (*export.Sender, error) {
	secretOf, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	secret, err := secretOf(export.CredentialSource(to), export.CredentialField(to))
	if err != nil {
		return nil, err
	}
	return export.NewSender(to, cfg.ExportSettings(to), secret)
}

// delivery is where an export's records go: the file named, which only
// its owner can read (the records say where an organization is weak), and
// the system send sends to (to names it in what is printed); with
// neither, out.
type delivery struct {
	format, path string
	send         recordSender
	to           string
	out, errout  io.Writer
}

// check refuses a format records are not written in.
func (d delivery) check() error {
	if d.format != export.FormatJSONL && d.format != export.FormatCSV {
		return fmt.Errorf("export format %q: use %s or %s", d.format, export.FormatJSONL, export.FormatCSV)
	}
	return nil
}

// deliver writes or sends the records, of one kind: columns are its CSV
// columns, and noun what it is called in what is printed (findings).
func (d delivery) deliver(ctx context.Context, columns []string, records []export.Record, noun string) error {
	if d.path == "" && d.send == nil {
		return export.Write(d.out, d.format, columns, records)
	}
	if d.path != "" {
		err := writeOwnerFile(d.path, func(w io.Writer) error { return export.Write(w, d.format, columns, records) })
		if err != nil {
			return err
		}
	}
	if d.send == nil {
		return nil
	}
	sent, err := d.send.Send(ctx, records)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(d.out, "Sent %d %s to %s\n", sent, noun, d.to)
	return err
}

// exportRequest is what an export was asked for.
type exportRequest struct {
	operation   string
	domain, org string
	since       string
	limits      lens.LensLimits
	// reconcile: the inventory file, the columns the user named and the
	// statuses that say an asset is out of use
	inventory, columns, retired string
	// from is the system reconcile reads the inventory from, in place of
	// a file, and scan a scan's results it reads in place of one; apply
	// lets the inventory be put into NetBox
	from  string
	scan  string
	apply bool
	// system is the system of record the inventory is read from, put
	// into or written files for, when one is
	system inventorySystem
	// source is what reconcile reads the inventory from (-from): a
	// system of record or an account that is only read
	source inventorySource
	// stix: the mark the bundle carries, what it holds, and the TAXII
	// server it is added to, when one is
	tlp, include string
	push         bundlePusher
	// sarif: the system the log is given to, when one is
	report reportPusher
	// misp: the instance the event is put into, when it is, and who the
	// event reaches
	misp    mispInstance
	mispOpt misp.Options
	// alerts: the least severe finding sent, the file that remembers what
	// was sent, and the destination, when the run sends
	minSeverity, memory string
	alerter             alerter
	// kinds are the only finding kinds alerts tell of, when any are named:
	// at any severity, unless minSeverity is named too
	kinds []string
	// alerters are the destinations, by name, when -to names several
	alerters map[string]alerter
	// proposals: alerts tell of the proposals newly awaiting review, read
	// from journal, in place of a subject's findings
	proposals bool
	journal   *review.Journal
	// tickets: the system they are kept in
	ticketer ticketer
	// sysreptor: the project findings are added to, when they are;
	// faraday: the workspace they are sent to, when they are
	project   reportProject
	workspace faradayWorkspace
	// targets, nmap, burp, zap: the engagement's scope file as it was
	// named, the scope read from it, and whether only the subject's own
	// addresses are written. include is also what a target list, a Burp
	// scope and a ZAP context hold.
	scopePath string
	scope     *engagement.Scope
	own       bool
}

// check refuses a request that asks for what its export does not do.
func (req exportRequest) check(d delivery) error {
	isInventory := req.operation == "export-inventory"
	reconcile := req.operation == "export-reconcile"
	// ServiceNow's name is its tickets for amass export tickets, and its
	// CMDB otherwise
	tickets, toTicket := req.operation == "export-tickets", knownTicket(strings.ToLower(d.to))
	toSystem, filesFor := knownSystem(d.to) && !tickets, knownSystem(d.format)
	systems := strings.Join(systemNames(), ", ")
	bundle, toTAXII := req.operation == "export-stix", strings.EqualFold(d.to, taxii.Name)
	toOpenCTI := strings.EqualFold(d.to, opencti.Name)
	event, toMISP := req.operation == "export-misp", strings.EqualFold(d.to, misp.Name)
	sarifLog, toDojo := req.operation == "export-sarif", strings.EqualFold(d.to, defectdojo.Name)
	alerts, toAlert := req.operation == "export-alerts", knownAlerts(d.to)
	aim := aimedOps[req.operation]
	// the report tool an export writes findings for, and the one -to names
	report, toReport := reportOps[req.operation], knownReport(strings.ToLower(d.to))
	switch {
	case report != "" && d.to != "" && !strings.EqualFold(d.to, report):
		return fmt.Errorf("amass export %s goes to a file (-o), to standard output or into the tool itself (-to %s), "+
			"not to %s", report, report, d.to)
	case toReport && report == "":
		return fmt.Errorf("only amass export %s goes to it (-to %s)", strings.ToLower(d.to), strings.ToLower(d.to))
	case report != "" && d.to != "" && d.path != "":
		return fmt.Errorf("-o writes the findings and -to %s gives them to the tool: use one", report)
	case aim && report == "" && d.to != "":
		return fmt.Errorf("what aims another tool goes to a file (-o) or to standard output, not to %s", d.to)
	case !aim && (req.scopePath != "" || req.own):
		return errors.New("-scope and -own are for the exports that aim other tools: targets, nmap, burp, zap, " +
			"wordlist, navigator, bloodhound; -scope also holds the findings for a report tool: " +
			strings.Join(reportNames(), ", "))
	case tickets && !toTicket:
		return errors.New("amass export tickets needs where to keep them: -to " + strings.Join(ticketNames(), ", "))
	case toTicket && !tickets && !toSystem:
		return fmt.Errorf("only amass export tickets goes to %s (-to %s)", d.to, d.to)
	case tickets && d.path != "":
		return errors.New("tickets are kept in a ticket system, not written: amass export findings writes the " +
			"findings to a file")
	case alerts && !toAlert && !toSystem:
		return errors.New("amass export alerts needs where to send them: -to " + strings.Join(alertNames(), ", "))
	case toAlert && !alerts:
		return fmt.Errorf("only amass export alerts goes to %s (-to %s)", d.to, d.to)
	case alerts && d.path != "":
		return errors.New("alerts are sent, not written: amass export findings writes the findings to a file")
	case len(req.kinds) > 0 && (!alerts || req.proposals):
		return errors.New("-kinds is for amass export alerts of a subject's findings")
	case req.minSeverity != "" && !alerts && !tickets && report == "":
		return errors.New("-min-severity is for amass export alerts and tickets, and for the findings for a report " +
			"tool: " + strings.Join(reportNames(), ", "))
	case sarifLog && d.to != "" && !toDojo:
		return fmt.Errorf("a SARIF log goes to a file (-o) or to DefectDojo (-to %s), not to %s", defectdojo.Name, d.to)
	case toDojo && !sarifLog:
		return fmt.Errorf("only amass export sarif goes to DefectDojo (-to %s)", defectdojo.Name)
	case bundle && d.to != "" && !toTAXII && !toOpenCTI:
		return fmt.Errorf("a STIX bundle goes to a file (-o), a TAXII server (-to %s) or OpenCTI (-to %s), not to %s",
			taxii.Name, opencti.Name, d.to)
	case toTAXII && !bundle:
		return fmt.Errorf("only amass export stix goes to a TAXII server (-to %s)", taxii.Name)
	case toOpenCTI && !bundle:
		return fmt.Errorf("only amass export stix goes to OpenCTI (-to %s)", opencti.Name)
	case event && d.to != "" && !toMISP:
		return fmt.Errorf("a MISP event goes to a file (-o) or into MISP (-to %s), not to %s", misp.Name, d.to)
	case toMISP && !event:
		return fmt.Errorf("only amass export misp goes to MISP (-to %s)", misp.Name)
	case !bundle && !event && req.tlp != "":
		return errors.New("-tlp is for amass export stix and misp")
	case !bundle && !event && !aim && req.include != "":
		return errors.New("-include is for amass export stix, misp, targets, burp, zap, wordlist and bloodhound")
	case toSystem && !isInventory:
		return fmt.Errorf("only amass export inventory goes to %s (-to %s)", d.to, d.to)
	case req.apply && !toSystem && !alerts && !tickets && (report == "" || d.to == ""):
		return errors.New("-apply is for amass export alerts and tickets, for amass export inventory -to a " +
			"system: " + systems + ", and for the findings given to a report tool with -to: " +
			strings.Join(reportNames(), ", "))
	case filesFor && (!isInventory || d.to != "" || d.path == ""):
		return fmt.Errorf("-format %s writes the files that system imports: use it with amass export inventory "+
			"and -o <directory>", d.format)
	case req.from != "" && !reconcile:
		return errors.New("-from is for amass reconcile")
	case req.from != "" && !knownSource(req.from):
		return fmt.Errorf("-from %q: an inventory can be read from %s", req.from, strings.Join(sourceNames(), ", "))
	case req.scan != "" && !reconcile:
		return errors.New("-scan is for amass reconcile")
	case (req.from != "" && req.inventory != "") || (req.scan != "" && (req.from != "" || req.inventory != "")):
		return errors.New("use one of -inventory <file>, -from <system> and -scan <file>")
	case reconcile && req.inventory == "" && req.from == "" && req.scan == "":
		return errors.New("amass reconcile needs what to compare with: -inventory <file>, -scan <a scan's " +
			"results>, or -from one of " + strings.Join(sourceNames(), ", "))
	}
	if filesFor {
		return nil
	}
	if alerts || tickets {
		_, err := export.MostSevere(nil, req.minSeverity)
		return err
	}
	if aim {
		if d.format != export.FormatJSONL {
			return errors.New("-format is not for an export that aims another tool: each writes one format")
		}
		return req.checkKinds()
	}
	if bundle || sarifLog || event {
		if d.format != export.FormatJSONL && d.format != "json" {
			return errors.New("a STIX bundle, a SARIF log and a MISP event are JSON: -format is not for them")
		}
		if event {
			if err := (stix.Options{Include: req.include}).Check(); err != nil {
				return err
			}
			return misp.Options{TLP: req.tlp, Distribution: req.mispOpt.Distribution,
				SharingGroup: req.mispOpt.SharingGroup}.Check()
		}
		if sarifLog {
			return nil
		}
		return stix.Options{TLP: req.tlp, Include: req.include}.Check()
	}
	return d.check()
}

// runExport runs one export. The subject is resolved as a lens resolves
// it; a time is read as the changes lens reads -since.
func runExport(ctx context.Context, g groupGraph, req exportRequest, d delivery) error {
	if err := req.check(d); err != nil {
		return err
	}
	if req.operation == "export-findings" {
		return exportFindings(ctx, g, req.domain, req.org, req.limits, d)
	}
	if req.proposals {
		if req.operation != "export-alerts" {
			return errors.New("-proposals is only for amass export alerts")
		}
		return exportProposalAlerts(ctx, g, req, d)
	}
	// all is everything stored, whatever its age: reconcile compares with
	// it, and what aims another tool keeps every service
	aim := aimedOps[req.operation]
	all := (req.operation == "export-reconcile" || aim) && strings.EqualFold(strings.TrimSpace(req.since), "all")
	var since time.Time
	if !all {
		var err error
		if since, err = parseSince(req.since, time.Now()); err != nil {
			return err
		}
	}
	root, err := groupRoot(ctx, g, req.domain, req.org)
	if err != nil {
		return err
	}
	switch req.operation {
	case "export-stix":
		return exportSTIX(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-misp":
		return exportMISP(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-sarif":
		return exportSARIF(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-alerts":
		return exportAlerts(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-tickets":
		return exportTickets(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-navigator":
		return exportNavigator(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-sysreptor":
		return exportSysReptor(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-faraday":
		return exportFaraday(ctx, g, oamrepo.Catalog{}, root, req, d)
	case "export-changes":
		return exportChanges(ctx, g, oamrepo.Catalog{}, root, since, req.limits, d)
	case "export-inventory":
		switch {
		case knownSystem(d.to):
			return exportToSystem(ctx, g, oamrepo.Catalog{}, root, req, d)
		case knownSystem(d.format):
			return exportSystemFiles(ctx, g, oamrepo.Catalog{}, root, req, d)
		}
		return exportInventory(ctx, g, oamrepo.Catalog{}, root, req.limits, d)
	}
	if since.IsZero() && !all {
		since = lens.DefaultChangesSince()
	}
	if req.operation == "export-bloodhound" {
		return exportBloodHound(ctx, g, oamrepo.Catalog{}, root, req, since, d)
	}
	if aim {
		return exportTargets(ctx, g, oamrepo.Catalog{}, root, req, since, d)
	}
	return exportReconcile(ctx, g, oamrepo.Catalog{}, root, req, since, d)
}

// exportFindings delivers the findings of a domain (-d) or an organization
// (-org) as records, one for each asset: the findings the lenses give the
// attack-path planner, each with the attack step that uses it. It reads
// only.
func exportFindings(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits,
	d delivery) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if err := d.check(); err != nil {
		return err
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return err
	}
	r, err := attack.Plan(ctx, g, oamrepo.Catalog{}, root, limits)
	if err != nil {
		return err
	}
	c, err := attack.Rules()
	if err != nil {
		return err
	}
	records := r.ExportFindings(c, time.Now())
	return d.deliver(ctx, export.FindingColumns(), export.Records(records), "findings")
}

// exportChanges delivers what changed in what root controls since a time
// (the lens's default window when it is zero) as records: one for each
// asset and relation that appeared or went quiet, and each crawled page
// that answers differently. It reads only, and says when the lens stopped
// early, since a feed that is partial looks like one that is whole.
func exportChanges(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, since time.Time,
	limits lens.LensLimits, d delivery) error {
	if err := d.check(); err != nil {
		return err
	}
	r, err := lens.FindChanges(lens.WithEveryChange(ctx), g, schema, root, since, limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "The changes are partial: the lens stopped early (%s)\n", r.Reason)
	}
	if r.AnswersCut {
		_, _ = fmt.Fprintf(d.errout, "Only the newest %d changed pages are given\n", len(r.Answers))
	}
	return d.deliver(ctx, export.ChangeColumns(), export.Records(r.ExportChanges(time.Now())), "changes")
}
