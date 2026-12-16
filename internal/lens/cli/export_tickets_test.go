// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeDesk keeps tickets as a ticket system would: by key, with the
// notes each was given.
type fakeDesk struct {
	ids    map[string]string
	closed map[string]bool
	notes  map[string][]string
	finds  int
	// closes is a desk set up to have Amass close tickets
	closes bool
}

func newFakeDesk() *fakeDesk {
	return &fakeDesk{ids: map[string]string{}, closed: map[string]bool{}, notes: map[string][]string{}}
}

func (f *fakeDesk) Label() string { return "Jira" }

func (f *fakeDesk) Find(_ context.Context, key string) (string, string, bool, error) {
	f.finds++
	id := f.ids[key]
	return id, id, f.closed[id], nil
}

func (f *fakeDesk) Create(_ context.Context, t ticket.Ticket) (string, string, error) {
	id := fmt.Sprintf("SEC-%d", len(f.ids)+1)
	f.ids[t.Key] = id
	return id, id, nil
}

func (f *fakeDesk) Note(_ context.Context, id, line string, list []string) error {
	f.notes[id] = append(f.notes[id], line+" ["+strings.Join(list, ", ")+"]")
	return nil
}

func (f *fakeDesk) Closes() bool { return f.closes }

func (f *fakeDesk) Close(_ context.Context, id, line string) error {
	if !f.closes {
		return fmt.Errorf("%s was closed by a desk that does not close", id)
	}
	f.notes[id] = append(f.notes[id], line)
	f.closed[id] = true
	return nil
}

func ticketFindings(hosts ...string) []export.Finding {
	out := []export.Finding{{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability",
		Severity: "high", Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443",
		Vulnerability: "CVE-2021-23017"}}
	for _, host := range hosts {
		out = append(out, export.Finding{Lens: "exposure", Kind: "remote_access",
			Title: "Remote access open to the Internet", Severity: "high", Asset: host, AssetType: "FQDN"})
	}
	return out
}

// With a system set up to close them, a ticket says so when it is made,
// and one whose findings are gone is closed: only with -apply, and not
// when it is closed already.
func TestTicketRunCloses(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "alerts.json")
	desk := newFakeDesk()
	desk.closes = true
	var made []ticket.Ticket
	var out bytes.Buffer
	d := delivery{to: "jira", out: &out, errout: &out}
	run := func(apply bool, findings []export.Finding) error {
		t.Helper()
		out.Reset()
		memory, err := alert.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r := ticketRun{subject: "Acme Example", subjectType: "Organization", memory: memory, apply: apply, to: desk}
		if r.tickets, r.all, err = ticket.Tickets("Organization", "Acme Example", findings, ""); err != nil {
			t.Fatal(err)
		}
		err = r.keep(ctx, d)
		made = r.tickets
		return err
	}
	if err := run(true, ticketFindings("vpn.acme.example")); err != nil || len(made) != 2 || !made[0].Closes ||
		!strings.Contains(made[0].Closing(), "closes this ticket") || !strings.Contains(out.String(), "0 closed") {
		t.Fatalf("the first run: %v: %s", err, out.String())
	}
	remote := desk.ids[ticket.Key("Organization", "Acme Example", "exposure/remote_access")]
	if err := run(false, ticketFindings()); err != nil || desk.closed[remote] ||
		!strings.Contains(out.String(), "Would close "+remote) || !strings.Contains(out.String(), "1 to close") {
		t.Errorf("a preview of a close: %v: %s", err, out.String())
	}
	if err := run(true, ticketFindings()); err != nil || !desk.closed[remote] ||
		strings.Join(desk.notes[remote], "|") != ticket.GoneClosing || !strings.Contains(out.String(), "Closed "+remote) {
		t.Errorf("a close: %v, notes %v: %s", err, desk.notes, out.String())
	}
	// back and gone again: a ticket closed already is only commented on
	if err := run(true, ticketFindings("vpn.acme.example")); err != nil {
		t.Fatal(err)
	}
	if err := run(true, ticketFindings()); err != nil || len(desk.notes[remote]) != 2 ||
		desk.notes[remote][1] != ticket.Gone+" []" || !strings.Contains(out.String(), "0 closed") {
		t.Errorf("a ticket closed already: %v, notes %v: %s", err, desk.notes[remote], out.String())
	}
}

// A run without -apply says what it would create and changes nothing;
// with it, each kind of finding gets one ticket, a ticket whose assets
// changed gets a comment, one that did not is left alone, and one whose
// findings are gone is told so once.
func TestTicketRun(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "alerts.json")
	desk := newFakeDesk()
	var out, errout bytes.Buffer
	d := delivery{to: "jira", out: &out, errout: &errout}
	run := func(apply bool, findings []export.Finding, partial string) error {
		t.Helper()
		out.Reset()
		errout.Reset()
		memory, err := alert.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r := ticketRun{subject: "Acme Example", subjectType: "Organization", partial: partial, memory: memory,
			apply: apply, to: desk}
		if r.tickets, r.all, err = ticket.Tickets("Organization", "Acme Example", findings, ""); err != nil {
			t.Fatal(err)
		}
		return r.keep(ctx, d)
	}

	if err := run(false, ticketFindings("vpn.acme.example"), ""); err != nil {
		t.Fatal(err)
	}
	if len(desk.ids) != 0 || !strings.Contains(out.String(), "Would create: CVE-2021-23017: Software with a known "+
		"vulnerability (Acme Example). Affected: 1.") || !strings.Contains(out.String(), "2 to create, 0 to comment on") ||
		!strings.Contains(out.String(), "add -apply") {
		t.Errorf("the preview: %s", out.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a preview remembered something")
	}

	if err := run(true, ticketFindings("vpn.acme.example"), ""); err != nil || len(desk.ids) != 2 ||
		!strings.Contains(out.String(), "Created SEC-1: ") || !strings.Contains(out.String(), "Jira for Acme Example: "+
		"2 created, 0 commented on, 0 unchanged") {
		t.Errorf("the first run: %d tickets, %v: %s", len(desk.ids), err, out.String())
	}
	if err := run(true, ticketFindings("vpn.acme.example"), ""); err != nil || len(desk.ids) != 2 || len(desk.notes) != 0 ||
		!strings.Contains(out.String(), "0 created, 0 commented on, 2 unchanged") {
		t.Errorf("the second run: %v, notes %v: %s", err, desk.notes, out.String())
	}

	// another asset is affected: the ticket of its kind is commented on,
	// in a preview only said to be
	remote := desk.ids[ticket.Key("Organization", "Acme Example", "exposure/remote_access")]
	more := ticketFindings("vpn.acme.example", "rdp.acme.example")
	if err := run(false, more, ""); err != nil || len(desk.notes) != 0 ||
		!strings.Contains(out.String(), "Would comment on "+remote+": the affected assets changed. Affected: 2.") {
		t.Errorf("a preview of a change: %v: %s", err, out.String())
	}
	if err := run(true, more, ""); err != nil || len(desk.notes[remote]) != 1 ||
		desk.notes[remote][0] != "OWASP Amass: the affected assets changed. Affected: 2. [rdp.acme.example, vpn.acme.example]" ||
		!strings.Contains(out.String(), "0 created, 1 commented on, 1 unchanged") {
		t.Errorf("a change: %v, notes %v: %s", err, desk.notes, out.String())
	}
	if err := run(true, more, ""); err != nil || len(desk.notes[remote]) != 1 {
		t.Errorf("the change is said twice: %v", desk.notes)
	}

	// the remote access findings are gone: nothing is said while a lens
	// did not finish, then the ticket is told once; closed tickets are
	// said to be
	desk.closed[desk.ids[ticket.Key("Organization", "Acme Example", "CVE-2021-23017")]] = true
	if err := run(true, ticketFindings(), "exposure"); err != nil || len(desk.notes[remote]) != 1 ||
		!strings.Contains(errout.String(), "The exposure lens did not finish") ||
		!strings.Contains(errout.String(), "is closed, and Amass still reports it") {
		t.Errorf("a partial run: %v, notes %v: %s", err, desk.notes, errout.String())
	}
	if err := run(true, ticketFindings(), ""); err != nil || len(desk.notes[remote]) != 2 ||
		!strings.HasPrefix(desk.notes[remote][1], ticket.Gone) ||
		!strings.Contains(out.String(), "Commented on "+remote+": Amass no longer reports it") {
		t.Errorf("findings gone: %v, notes %v: %s", err, desk.notes, out.String())
	}
	if err := run(true, ticketFindings(), ""); err != nil || len(desk.notes[remote]) != 2 {
		t.Errorf("gone is said twice: %v", desk.notes)
	}
	// they come back: the ticket is there, and is taken as it is
	if err := run(true, ticketFindings("vpn.acme.example"), ""); err != nil || len(desk.ids) != 2 ||
		len(desk.notes[remote]) != 2 {
		t.Errorf("findings that came back: %v, %d tickets, notes %v", err, len(desk.ids), desk.notes)
	}

	// another machine, with no memory: the tickets are found, not made
	// again, and nothing is said of them
	path = filepath.Join(t.TempDir(), "alerts.json")
	if err := run(true, ticketFindings("vpn.acme.example"), ""); err != nil || len(desk.ids) != 2 ||
		len(desk.notes[remote]) != 2 || !strings.Contains(out.String(), "0 created, 0 commented on, 2 unchanged") {
		t.Errorf("a run with no memory: %v, %d tickets: %s", err, len(desk.ids), out.String())
	}

	// at most fifty are created in one run
	many := newFakeDesk()
	var findings []export.Finding
	for i := 0; i < 53; i++ {
		findings = append(findings, export.Finding{Lens: "exposure", Kind: fmt.Sprintf("kind_%d", i), Title: "A kind",
			Severity: "high", Asset: "vpn.acme.example", AssetType: "FQDN"})
	}
	desk, path = many, filepath.Join(t.TempDir(), "alerts.json")
	if err := run(true, findings, ""); err != nil || len(many.ids) != 50 ||
		!strings.Contains(out.String(), "3 more wait for the next run") {
		t.Errorf("a first run of many: %v, %d tickets: %s", err, len(many.ids), out.String())
	}
	if err := run(true, findings, ""); err != nil || len(many.ids) != 53 {
		t.Errorf("the run after: %v, %d tickets", err, len(many.ids))
	}
}

// amass export tickets reads a stored domain's findings and, without
// -apply, only says what it would create.
func TestExportTickets(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	desk := newFakeDesk()
	var out, errout bytes.Buffer
	d := delivery{to: "jira", out: &out, errout: &errout}
	req := exportRequest{operation: "export-tickets", minSeverity: "info", ticketer: desk,
		memory: filepath.Join(t.TempDir(), "alerts.json")}
	if err := exportTickets(context.Background(), g, catalog, g.Assets["owasp.org"], req, d); err != nil {
		t.Fatal(err)
	}
	if len(desk.ids) != 0 || desk.finds == 0 || !strings.Contains(out.String(), "Would create: ") ||
		!strings.Contains(out.String(), "(owasp.org)") || !strings.Contains(out.String(), "add -apply") ||
		strings.Contains(out.String(), "Shared Person") {
		t.Errorf("the preview: %s", out.String())
	}
	req.ticketer = nil
	if err := exportTickets(context.Background(), g, catalog, g.Assets["owasp.org"], req, d); err == nil {
		t.Error("tickets were kept nowhere")
	}
}

// A request for tickets needs somewhere to keep them; ServiceNow's name
// means its tickets here and its CMDB for an inventory; Jira takes
// nothing but tickets.
func TestExportTicketsRequest(t *testing.T) {
	tickets := func(to string, req exportRequest) error {
		req.operation = "export-tickets"
		return req.check(delivery{to: to, format: export.FormatJSONL})
	}
	for name, err := range map[string]error{
		"tickets to nowhere":        tickets("", exportRequest{}),
		"tickets to a channel":      tickets("slack", exportRequest{}),
		"tickets to NetBox":         tickets("netbox", exportRequest{}),
		"tickets of no such floor":  tickets("jira", exportRequest{minSeverity: "urgent"}),
		"tickets written to a file": exportRequest{operation: "export-tickets"}.check(delivery{to: "jira", path: "x"}),
		"findings to Jira":          exportRequest{operation: "export-findings"}.check(delivery{to: "jira", format: export.FormatJSONL}),
		"alerts to Jira":            exportRequest{operation: "export-alerts"}.check(delivery{to: "jira"}),
		"findings to ServiceNow":    exportRequest{operation: "export-findings"}.check(delivery{to: "servicenow", format: export.FormatJSONL}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"tickets to Jira":                tickets("Jira", exportRequest{}),
		"tickets to ServiceNow, applied": tickets("servicenow", exportRequest{apply: true, minSeverity: "medium"}),
		"an inventory to ServiceNow":     exportRequest{operation: "export-inventory"}.check(delivery{to: "servicenow", format: export.FormatJSONL}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// A ticket system is made from its settings and its credentials, for a
// preview too, since a preview asks it what it holds.
func TestNewTicketer(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := newTicketer("jira", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.jira lacks url and project") {
		t.Errorf("Jira with no settings: %v", err)
	}
	if _, err := newTicketer("servicenow", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.servicenow lacks url") {
		t.Errorf("ServiceNow with no settings: %v", err)
	}
	if _, err := newTicketer("github", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.github repository") {
		t.Errorf("GitHub with no settings: %v", err)
	}
	if _, err := newTicketer("gitlab", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.gitlab project") {
		t.Errorf("GitLab with no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"jira":       map[string]interface{}{"url": "https://acme.atlassian.example", "project": "SEC"},
		"servicenow": map[string]interface{}{"url": "https://acme.service-now.example", "ticket_table": "sn_si_incident"},
		"github":     map[string]interface{}{"repository": "acme/security", "close": "true"},
		"gitlab":     map[string]interface{}{"project": "acme/security", "url": "https://gitlab.acme.example"},
	}
	if _, err := newTicketer("github", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export GitHub apikey") {
		t.Errorf("GitHub with no token: %v", err)
	}
	if _, err := newTicketer("jira", cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export Jira username") {
		t.Errorf("Jira with no credentials: %v", err)
	}
	environ := []string{"AMASS_SECRET_JIRA_USERNAME=sec@acme.example", "AMASS_SECRET_JIRA_APIKEY=t",
		"AMASS_SECRET_SERVICENOW_APIKEY=t", "AMASS_SECRET_GITHUB_APIKEY=t", "AMASS_SECRET_GITLAB_APIKEY=t"}
	for _, name := range ticketNames() {
		if to, err := newTicketer(name, cfg, nil, none, environ); err != nil || to == nil {
			t.Errorf("%s with its settings and credentials: %v", name, err)
		}
	}
	// Jira Data Center takes a personal access token alone, or a username
	// and its password
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"jira":       map[string]interface{}{"url": "https://jira.acme.example", "project": "SEC", "deployment": "datacenter"},
		"servicenow": map[string]interface{}{"url": "https://acme.service-now.example", "ticket_table": "sn_si_incident"},
	}
	for _, env := range [][]string{{"AMASS_SECRET_JIRA_APIKEY=t"},
		{"AMASS_SECRET_JIRA_USERNAME=sec", "AMASS_SECRET_JIRA_PASSWORD=p"}} {
		if to, err := newTicketer("jira", cfg, nil, none, env); err != nil || to == nil {
			t.Errorf("Jira Data Center with %v: %v", env, err)
		}
	}
	if _, err := newTicketer("jira", cfg, nil, none, []string{"AMASS_SECRET_JIRA_USERNAME=sec"}); err == nil ||
		!strings.Contains(err.Error(), "personal access token") {
		t.Errorf("Jira Data Center with a username alone: %v", err)
	}
	if strings.Join(ticketNames(), " ") != "github gitlab jira servicenow" || knownTicket("slack") {
		t.Errorf("where tickets are kept: %v", ticketNames())
	}

	for _, c := range []struct {
		operation, to        string
		made, system, sender bool
	}{
		{"export-tickets", "jira", true, false, false},
		{"export-tickets", "ServiceNow", true, false, false},
		{"export-tickets", "slack", false, false, false},
		{"export-findings", "jira", false, false, false},
		{"export-inventory", "servicenow", false, true, false},
	} {
		req, d := exportRequest{operation: c.operation}, delivery{to: c.to, format: export.FormatJSONL}
		if err := connectExport(&req, &d, cfg, nil, none, environ); err != nil {
			t.Errorf("%s -to %q: %v", c.operation, c.to, err)
			continue
		}
		if (req.ticketer != nil) != c.made || (req.system != nil) != c.system || (d.send != nil) != c.sender {
			t.Errorf("%s -to %q: a ticket system %v, a system of record %v, a sender %v", c.operation, c.to,
				req.ticketer != nil, req.system != nil, d.send != nil)
		}
	}
}
