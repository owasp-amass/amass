// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/export/alert/pagerduty"
	"github.com/owasp-amass/amass/v5/internal/export/alert/slack"
	"github.com/owasp-amass/amass/v5/internal/export/alert/soar"
	"github.com/owasp-amass/amass/v5/internal/export/alert/teams"
	"github.com/owasp-amass/amass/v5/internal/export/alert/webhook"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

const (
	// maxAlerts is the most findings one run sends: a first run against a
	// large subject does not flood a channel, and what is left goes with
	// the next run.
	maxAlerts = 100
	// previewAlerts is how many findings a preview lists.
	previewAlerts = 20
	// alertMemoryFile is the file, beside the review journal, that
	// remembers what each destination was told.
	alertMemoryFile = "alerts.json"
)

// alerter tells a destination of a subject's new findings, and of those
// it was told of that are gone (slack.Client, teams.Client,
// pagerduty.Client). Each returns how many it dealt with before an error.
type alerter interface {
	Send(ctx context.Context, subject string, items []alert.Item) (int, error)
	Resolve(ctx context.Context, subject string, prints []string) (int, error)
}

// alertMakers make the destinations alerts go to, by the name -to gives
// each: from its settings in the configuration, when it has any, and its
// one secret.
var alertMakers = map[string]func(settings map[string]string, secret secretOf) (alerter, error){
	slack.Name: func(settings map[string]string, secret secretOf) (alerter, error) {
		hook, err := webhookOf(slack.Name, slack.CredentialSource, settings, secret)
		if err != nil {
			return nil, err
		}
		c, err := slack.New(hook)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	teams.Name: func(settings map[string]string, secret secretOf) (alerter, error) {
		hook, err := webhookOf(teams.Name, teams.CredentialSource, settings, secret)
		if err != nil {
			return nil, err
		}
		c, err := teams.New(hook)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	webhook.Name: func(settings map[string]string, secret secretOf) (alerter, error) {
		address, err := webhookOf(webhook.Name, webhook.CredentialSource, settings, secret)
		if err != nil {
			return nil, err
		}
		key, err := secret(webhook.CredentialSource, "apikey")
		if err != nil {
			return nil, err
		}
		c, err := webhook.New(address, key)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	pagerduty.Name: func(settings map[string]string, secret secretOf) (alerter, error) {
		if err := checkSettings(pagerduty.Name, settings, pagerduty.Settings()); err != nil {
			return nil, err
		}
		key, err := secret(pagerduty.CredentialSource, "apikey")
		if err != nil {
			return nil, err
		}
		c, err := pagerduty.New(settings, key)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	soar.Name: func(settings map[string]string, secret secretOf) (alerter, error) {
		if err := checkSettings(soar.Name, settings, soar.Settings()); err != nil {
			return nil, err
		}
		key, err := secret(soar.CredentialSource, "apikey")
		if err != nil {
			return nil, err
		}
		c, err := soar.New(settings, key)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
}

// webhookOf reads a chat channel's webhook address, which is its one
// secret. A channel has no settings: its address is not for the
// configuration.
func webhookOf(name, source string, settings map[string]string, secret secretOf) (string, error) {
	if len(settings) > 0 {
		return "", fmt.Errorf("options.export.%s takes no settings: the webhook's address is a secret, stored with "+
			"amass secrets set -set export %s secret", name, source)
	}
	return secret(source, "secret")
}

// alertNames lists where alerts go.
func alertNames() []string {
	names := make([]string, 0, len(alertMakers))
	for name := range alertMakers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// knownAlert reports whether name names a destination of alerts.
func knownAlert(name string) bool {
	_, ok := alertMakers[name]
	return ok
}

// alertTargets are the destinations -to names, separated by commas
// (slack,pagerduty), in lower case and each once, and whether every one
// of them is a destination of alerts.
func alertTargets(to string) ([]string, bool) {
	var out []string
	seen := map[string]bool{}
	for _, name := range strings.Split(to, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if !knownAlert(name) {
			return nil, false
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, len(out) > 0
}

// knownAlerts reports whether -to names destinations of alerts, one or
// several.
func knownAlerts(to string) bool {
	_, ok := alertTargets(to)
	return ok
}

// newAlerter makes the destination named, from the configuration and its
// stored secret.
func newAlerter(name string, cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (alerter, error) {
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	return alertMakers[name](cfg.ExportSettings(name), secret)
}

// splitKinds reads the finding kinds -kinds names, separated by commas.
func splitKinds(list string) []string {
	var out []string
	for _, k := range strings.Split(list, ",") {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// alertMemoryPath is where what was sent is remembered: beside the
// review journal, in the output directory.
func alertMemoryPath(journal string) string {
	return filepath.Join(filepath.Dir(journal), alertMemoryFile)
}

// exportAlerts tells each destination -to names of the findings of
// root it was not told of before: those at least as severe as the
// request asks for. Each destination is told, and remembered, on its
// own: one that fails does not stop the others. Without -apply it reads
// the database and the memory of what was sent, prints what it would
// send, and sends and remembers nothing.
func exportAlerts(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	findings, partial, err := aim.Findings(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	run := alertRun{subject: graph.AssetLabel(root), subjectType: root.Type, at: time.Now(), partial: partial,
		apply: req.apply, to: req.alerter}
	least := req.minSeverity
	if len(req.kinds) > 0 && least == "" {
		// the kinds named are sent whatever their severity
		least = export.SeverityInfo
	}
	if run.items, run.all, err = alert.Items(root.Type, run.subject, findings, least); err != nil {
		return err
	}
	if len(req.kinds) > 0 {
		run.items = alert.OfKinds(run.items, req.kinds)
	}
	if run.memory, err = alert.Open(req.memory); err != nil {
		return err
	}
	return run.announceEach(ctx, req, d)
}

// announceEach tells each destination -to names on its own: one that
// fails does not stop the others.
func (r alertRun) announceEach(ctx context.Context, req exportRequest, d delivery) error {
	names, ok := alertTargets(d.to)
	if !ok || len(names) == 1 {
		return r.announce(ctx, d)
	}
	var failed []error
	for _, name := range names {
		one := d
		one.to, r.to = name, req.alerters[name]
		if err := r.announce(ctx, one); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(failed...)
}

// alertRun is one run of amass export alerts for one subject.
type alertRun struct {
	subject, subjectType string
	at                   time.Time
	// items are the findings at least as severe as asked for, and all the
	// fingerprints of every finding
	items []alert.Item
	all   map[string]bool
	// partial names a lens that did not finish, when one did not
	partial string
	memory  *alert.Memory
	apply   bool
	to      alerter
}

// announce sends what is new and deals with what is gone, or with no
// -apply says what it would do. What a destination was told is
// remembered as it is told, so that a run cut short does not repeat
// itself.
func (r alertRun) announce(ctx context.Context, d delivery) error {
	key := alert.Key(d.to, r.subjectType, r.subject)
	fresh, gone := r.memory.Unsent(key, r.items), r.memory.Gone(key, r.all)
	if r.partial != "" && len(gone) > 0 {
		_, _ = fmt.Fprintf(d.errout, "The %s lens did not finish, so no finding is taken to be gone\n", r.partial)
		gone = nil
	}
	if len(fresh) == 0 && len(gone) == 0 {
		_, err := fmt.Fprintf(d.out, "Nothing new for %s since %s was last told\n", r.subject, d.to)
		return err
	}
	batch := fresh[:min(len(fresh), maxAlerts)]
	if !r.apply || r.to == nil {
		_, _ = fmt.Fprintf(d.out, "Would send %d new findings for %s to %s:\n", len(batch), r.subject, d.to)
		for i, it := range batch {
			if i == previewAlerts {
				_, _ = fmt.Fprintf(d.out, "  and %d more\n", len(batch)-i)
				break
			}
			_, _ = fmt.Fprintf(d.out, "  %-6s %s\n", it.Severity, it.Headline())
		}
		r.say(d, len(fresh)-len(batch), len(gone), "would be")
		_, err := fmt.Fprintln(d.out, "Nothing was sent: add -apply to send")
		return err
	}

	var sent int
	var err error
	if len(batch) > 0 {
		sent, err = r.to.Send(ctx, r.subject, batch)
		r.memory.Mark(key, batch[:sent], r.at)
		_, _ = fmt.Fprintf(d.out, "Sent %d new findings for %s to %s\n", sent, r.subject, d.to)
	}
	if err == nil {
		var resolved int
		if resolved, err = r.to.Resolve(ctx, r.subject, gone); err != nil {
			// only what was resolved before the error is forgotten
			gone = gone[:resolved]
		}
		r.memory.Forget(key, gone)
		if resolved > 0 {
			_, _ = fmt.Fprintf(d.out, "Resolved %d that are gone\n", resolved)
		}
		r.say(d, len(fresh)-sent, len(gone)-resolved, "were")
	}
	if serr := r.memory.Save(); serr != nil && err == nil {
		err = serr
	}
	return err
}

// say prints what is left for the next run and what is gone.
func (r alertRun) say(d delivery, waiting, gone int, were string) {
	if waiting > 0 {
		_, _ = fmt.Fprintf(d.out, "%d more wait for the next run: one run sends at most %d\n", waiting, maxAlerts)
	}
	if gone > 0 {
		_, _ = fmt.Fprintf(d.out, "%d sent before are gone and %s forgotten, to be sent again if they come back\n",
			gone, were)
	}
}
