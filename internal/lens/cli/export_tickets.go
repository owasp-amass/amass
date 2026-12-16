// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"sort"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
	"github.com/owasp-amass/amass/v5/internal/export/ticket/github"
	"github.com/owasp-amass/amass/v5/internal/export/ticket/gitlab"
	"github.com/owasp-amass/amass/v5/internal/export/ticket/jira"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

// maxTickets is the most tickets one run creates: a first run against a
// large subject does not fill a project, and the rest are created by the
// next run.
const maxTickets = 50

// ticketer keeps tickets in a ticket system (jira.Client,
// servicenow.Tickets). Find only reads; Create and Note change nothing a
// ticket holds. Close comments on a ticket and closes it, and is used
// only when Closes says the settings ask for it: off by default.
type ticketer interface {
	Label() string
	Find(ctx context.Context, key string) (id, shown string, closed bool, err error)
	Create(ctx context.Context, t ticket.Ticket) (id, shown string, err error)
	Note(ctx context.Context, id, line string, list []string) error
	Closes() bool
	Close(ctx context.Context, id, line string) error
}

// ticketMakers make the systems tickets are kept in, by the name -to
// gives each, from its settings in the configuration and its stored
// credentials.
var ticketMakers = map[string]func(settings map[string]string, secret secretOf) (ticketer, error){
	jira.Name: func(settings map[string]string, secret secretOf) (ticketer, error) {
		if err := checkSettings(jira.Name, settings, jira.Settings()); err != nil {
			return nil, err
		}
		var auth jira.Auth
		var err error
		if auth.Username, err = secret(jira.CredentialSource, "username"); err != nil {
			return nil, err
		}
		if auth.Token, err = secret(jira.CredentialSource, "apikey"); err != nil {
			return nil, err
		}
		if auth.Password, err = secret(jira.CredentialSource, "password"); err != nil {
			return nil, err
		}
		c, err := jira.New(settings, auth)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	servicenowName: func(settings map[string]string, secret secretOf) (ticketer, error) {
		if err := checkSettings(servicenowName, settings, servicenowSettings); err != nil {
			return nil, err
		}
		client, err := connectServiceNow(settings, secret)
		if err != nil {
			return nil, err
		}
		tickets, err := client.Tickets(settings[servicenowTicketTable])
		if err != nil {
			return nil, err
		}
		if err := tickets.CloseWith(settings[servicenowCloseState], settings[servicenowCloseCode]); err != nil {
			return nil, err
		}
		return tickets, nil
	},
	github.Name: func(settings map[string]string, secret secretOf) (ticketer, error) {
		if err := checkSettings(github.Name, settings, github.Settings()); err != nil {
			return nil, err
		}
		token, err := secret(github.CredentialSource, "apikey")
		if err != nil {
			return nil, err
		}
		c, err := github.New(settings, token)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	gitlab.Name: func(settings map[string]string, secret secretOf) (ticketer, error) {
		if err := checkSettings(gitlab.Name, settings, gitlab.Settings()); err != nil {
			return nil, err
		}
		token, err := secret(gitlab.CredentialSource, "apikey")
		if err != nil {
			return nil, err
		}
		c, err := gitlab.New(settings, token)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
}

// ticketNames lists where tickets are kept.
func ticketNames() []string {
	names := make([]string, 0, len(ticketMakers))
	for name := range ticketMakers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// knownTicket reports whether name names a system tickets are kept in.
func knownTicket(name string) bool {
	_, ok := ticketMakers[name]
	return ok
}

// newTicketer makes the ticket system named, from the configuration and
// its stored credentials.
func newTicketer(name string, cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (ticketer, error) {
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	return ticketMakers[name](cfg.ExportSettings(name), secret)
}

// exportTickets keeps a ticket for each kind of finding of root, and
// each known vulnerability, in the system -to names: it creates the
// tickets that system does not have, and comments on one whose affected
// assets changed. Without -apply it reads the database, the system and
// the memory of what was written, prints what it would do, and changes
// nothing.
func exportTickets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	findings, partial, err := aim.Findings(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	run := ticketRun{subject: graph.AssetLabel(root), subjectType: root.Type, partial: partial, apply: req.apply,
		to: req.ticketer}
	if run.tickets, run.all, err = ticket.Tickets(root.Type, run.subject, findings, req.minSeverity); err != nil {
		return err
	}
	if run.memory, err = alert.Open(req.memory); err != nil {
		return err
	}
	return run.keep(ctx, d)
}

// ticketRun is one run of amass export tickets for one subject.
type ticketRun struct {
	subject, subjectType string
	// tickets are those at least as severe as asked for, and all the keys
	// of every rule the subject has a finding of
	tickets []ticket.Ticket
	all     map[string]bool
	// partial names a lens that did not finish, when one did not
	partial string
	memory  *alert.Memory
	apply   bool
	to      ticketer
	// what the run did, or without -apply would do
	created, noted, closed, unchanged, waiting int
}

// keep creates and comments, or with no -apply says what it would do.
// What was written is remembered as it is written, so that a run cut
// short does not repeat itself.
func (r *ticketRun) keep(ctx context.Context, d delivery) error {
	if r.to == nil {
		return fmt.Errorf("%s is not set up", d.to)
	}
	// a ticket says whether Amass closes it
	for i := range r.tickets {
		r.tickets[i].Closes = r.to.Closes()
	}
	key := alert.Key(d.to, r.subjectType, r.subject)
	err := r.current(ctx, d, key)
	if err == nil {
		err = r.gone(ctx, d, key)
	}
	if r.apply {
		if serr := r.memory.Save(); serr != nil && err == nil {
			err = serr
		}
	}
	if err != nil {
		return err
	}
	closing := ""
	if r.to.Closes() {
		closing = fmt.Sprintf(", %d %s", r.closed, r.did("closed", "to close"))
	}
	_, _ = fmt.Fprintf(d.out, "%s for %s: %d %s, %d %s%s, %d unchanged\n", r.to.Label(), r.subject, r.created,
		r.did("created", "to create"), r.noted, r.did("commented on", "to comment on"), closing, r.unchanged)
	if r.waiting > 0 {
		_, _ = fmt.Fprintf(d.out, "%d more wait for the next run: one run creates at most %d\n", r.waiting, maxTickets)
	}
	if !r.apply {
		_, err = fmt.Fprintln(d.out, "Nothing was changed: add -apply to create and comment")
	}
	return err
}

// did picks the words for what was done, or without -apply would be.
func (r *ticketRun) did(done, would string) string {
	if r.apply {
		return done
	}
	return would
}

// current creates the tickets the system does not have and comments on
// those whose affected assets changed since the run last wrote them.
func (r *ticketRun) current(ctx context.Context, d delivery, key string) error {
	for _, t := range r.tickets {
		id, shown, closed, err := r.to.Find(ctx, t.Key)
		if err != nil {
			return err
		}
		last := r.memory.Value(key, t.Key)
		switch {
		case id == "" && r.created == maxTickets:
			r.waiting++
		case id == "" && r.apply:
			if _, shown, err = r.to.Create(ctx, t); err != nil {
				return err
			}
			r.memory.Set(key, t.Key, t.State())
			r.created++
			_, _ = fmt.Fprintf(d.out, "Created %s: %s. %s\n", shown, t.Summary(), t.Affected())
		case id == "":
			r.created++
			_, _ = fmt.Fprintf(d.out, "Would create: %s. %s\n", t.Summary(), t.Affected())
		case last == "" || last == t.State():
			// a ticket made before this memory was is taken as it is
			if r.apply {
				r.memory.Set(key, t.Key, t.State())
			}
			r.unchanged++
		default:
			if r.apply {
				if err := r.to.Note(ctx, id, t.Changed(), t.Listed()); err != nil {
					return err
				}
				r.memory.Set(key, t.Key, t.State())
			}
			r.noted++
			_, _ = fmt.Fprintf(d.out, "%s %s: the affected assets changed. %s\n",
				r.did("Commented on", "Would comment on"), shown, t.Affected())
		}
		if closed {
			_, _ = fmt.Fprintf(d.errout, "%s is closed, and Amass still reports it: %s\n", shown, t.Summary())
		}
	}
	return nil
}

// gone comments on the tickets whose findings are gone, or closes them
// when the settings ask for it, and forgets them, so that findings that
// come back are a change again. When a lens did not finish, none is
// taken to be gone.
func (r *ticketRun) gone(ctx context.Context, d delivery, key string) error {
	gone := r.memory.Gone(key, r.all)
	if r.partial != "" && len(gone) > 0 {
		_, _ = fmt.Fprintf(d.errout, "The %s lens did not finish, so no finding is taken to be gone\n", r.partial)
		return nil
	}
	for _, ticketKey := range gone {
		id, shown, closed, err := r.to.Find(ctx, ticketKey)
		if err != nil {
			return err
		}
		switch {
		case id != "" && !closed && r.to.Closes():
			if r.apply {
				if err := r.to.Close(ctx, id, ticket.GoneClosing); err != nil {
					return err
				}
			}
			r.closed++
			_, _ = fmt.Fprintf(d.out, "%s %s: Amass no longer reports it\n", r.did("Closed", "Would close"), shown)
		case id != "":
			if r.apply {
				if err := r.to.Note(ctx, id, ticket.Gone, nil); err != nil {
					return err
				}
			}
			r.noted++
			_, _ = fmt.Fprintf(d.out, "%s %s: Amass no longer reports it\n", r.did("Commented on", "Would comment on"),
				shown)
		}
		if r.apply {
			r.memory.Forget(key, []string{ticketKey})
		}
	}
	return nil
}
