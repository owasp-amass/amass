// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/asset-db/repository"
)

// connectExport makes what an export reads an inventory from and what it
// sends to, from the configuration and the stored credentials, so that a
// system that is not set up is refused before the database is read. A
// system of record takes no records: the inventory is read from it, put
// into it, or written as the files its import reads. A STIX bundle goes
// to a TAXII server and a SARIF log to DefectDojo, and nothing else goes
// to either, as alerts alone go to a chat channel or a paging service,
// and the findings for a report tool into that tool's project alone: any
// other pairing is left for the request's check to refuse. Records go
// to the system -to names.
func connectExport(req *exportRequest, d *delivery, cfg *config.Config, repo repository.Repository,
	lookup func(string) (string, bool), environ []string) error {
	target, files := strings.ToLower(d.to), strings.ToLower(d.format)
	if aimedOps[req.operation] {
		// what aims another tool is sent nowhere: its scope file is read,
		// and an engagement outside its dates refused, before the database
		// is. Findings for a report tool are held to the scope too, and
		// may be given to the tool itself: where they go is made for a
		// preview as well, which asks the tool what it holds or whether
		// it is there.
		if err := req.readScope(cfg, time.Now()); err != nil {
			return err
		}
		if tool := reportOps[req.operation]; tool == "" || target != tool {
			return nil
		}
		d.to = target
		if target == faraday.Name {
			to, err := newFaradayWorkspace(cfg, repo, lookup, environ)
			if err != nil {
				return err
			}
			req.workspace = to
			return nil
		}
		to, err := newReportProject(target, cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.project = to
		return nil
	}
	if req.operation == "export-tickets" {
		// a ticket system is made for a preview too: a preview asks it
		// what it holds. Its name may also be a system of record's, which
		// tickets do not use.
		if !knownTicket(target) {
			return nil
		}
		to, err := newTicketer(target, cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.ticketer, d.to = to, target
		return nil
	}
	system, connect := "", true
	switch {
	case knownSystem(target):
		system, d.to = target, target
	case knownSystem(req.from):
		system = req.from
	case knownSystem(files):
		system, connect, d.format = files, false, files
	case knownAccount(req.from):
		made, err := newAccountSource(req.from, cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.source = made
	}
	if system != "" {
		made, err := newInventorySystem(system, cfg, repo, lookup, environ, connect)
		if err != nil {
			return err
		}
		req.system = made
		if system == req.from {
			req.source = made
		}
	}

	bundle, log := req.operation == "export-stix", req.operation == "export-sarif"
	switch {
	case req.operation == "export-alerts" && knownAlerts(target):
		// a destination is made only for a run that sends: a preview needs
		// no secret. -to may name several, each made before any is sent to.
		names, _ := alertTargets(target)
		d.to = strings.Join(names, ",")
		if req.apply {
			req.alerters = map[string]alerter{}
			for _, name := range names {
				to, err := newAlerter(name, cfg, repo, lookup, environ)
				if err != nil {
					return err
				}
				req.alerters[name], req.alerter = to, to
			}
		}
	case bundle && target == taxii.Name:
		push, err := stixPusher(cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.push = push
	case req.operation == "export-misp":
		// who the event reaches is read for a file too
		_, opt, err := mispSettings(cfg)
		if err != nil {
			return err
		}
		req.mispOpt = opt
		if target == misp.Name {
			to, err := newMISPInstance(cfg, repo, lookup, environ)
			if err != nil {
				return err
			}
			req.misp = to
		}
	case bundle && target == opencti.Name:
		push, err := openctiPusher(cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.push = push
	case log && target == defectdojo.Name:
		report, err := sarifPusher(cfg, repo, lookup, environ)
		if err != nil {
			return err
		}
		req.report = report
	case bundle, log, req.operation == "export-alerts", knownAlerts(target), knownTicket(target),
		knownReport(target), target == taxii.Name, target == opencti.Name, target == misp.Name,
		target == defectdojo.Name:
		// a pairing the request's check refuses: nothing is made for it
	case d.to != "" && !knownSystem(target):
		sender, err := exportSender(cfg, repo, d.to, lookup, environ)
		if err != nil {
			return err
		}
		d.send = sender
	}
	return nil
}
