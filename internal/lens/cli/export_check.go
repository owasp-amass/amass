// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
	"github.com/owasp-amass/amass/v5/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/asset-db/repository"
)

// checker is a system that can be asked, without being changed, whether
// its address answers and its credentials are taken.
type checker interface {
	Check(ctx context.Context) error
}

// checkTimeout bounds the check of one system.
const checkTimeout = 20 * time.Second

// The states a system is found in.
const (
	checkOK        = "ok"
	checkReady     = "ready"
	checkProblem   = "problem"
	checkUnreached = "unreachable"
	checkNotSetUp  = "not set up"
)

// CheckResult is what amass export check says of one system.
type CheckResult struct {
	Name   string `json:"name"`
	Use    string `json:"use"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// checkMaker makes a system as the export that uses it would, from the
// configuration and its stored credentials.
type checkMaker func(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (any, error)

// checkable are the systems amass export check knows, by name, with what
// each is used for. A name may be used for two things (ServiceNow keeps
// an inventory and tickets): each is checked.
func checkable() map[string][]struct {
	use  string
	make checkMaker
} {
	type entry = struct {
		use  string
		make checkMaker
	}
	out := map[string][]entry{}
	add := func(name, use string, make checkMaker) { out[name] = append(out[name], entry{use, make}) }
	for _, name := range export.Destinations() {
		add(name, "SIEM (findings, changes, inventory)", func(cfg *config.Config, repo repository.Repository,
			lookup func(string) (string, bool), environ []string) (any, error) {
			return exportSender(cfg, repo, name, lookup, environ)
		})
	}
	for _, name := range systemNames() {
		add(name, "inventory (export inventory -to, reconcile -from)", func(cfg *config.Config,
			repo repository.Repository, lookup func(string) (string, bool), environ []string) (any, error) {
			return newInventorySystem(name, cfg, repo, lookup, environ, true)
		})
	}
	for name := range accountSources {
		add(name, "account (reconcile -from)", func(cfg *config.Config, repo repository.Repository,
			lookup func(string) (string, bool), environ []string) (any, error) {
			return newAccountSource(name, cfg, repo, lookup, environ)
		})
	}
	for _, name := range alertNames() {
		add(name, "alerts", func(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
			environ []string) (any, error) {
			return newAlerter(name, cfg, repo, lookup, environ)
		})
	}
	for _, name := range ticketNames() {
		add(name, "tickets", func(cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
			environ []string) (any, error) {
			return newTicketer(name, cfg, repo, lookup, environ)
		})
	}
	add(taxii.Name, "STIX bundle (export stix -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return stixPusher(cfg, repo, lookup, environ)
	})
	add(opencti.Name, "STIX bundle (export stix -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return openctiPusher(cfg, repo, lookup, environ)
	})
	add(misp.Name, "MISP event (export misp -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return newMISPInstance(cfg, repo, lookup, environ)
	})
	add(defectdojo.Name, "SARIF log (export sarif -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return sarifPusher(cfg, repo, lookup, environ)
	})
	add(sysreptor.Name, "report tool (export sysreptor -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return newReportProject(sysreptor.Name, cfg, repo, lookup, environ)
	})
	add(faraday.Name, "report tool (export faraday -to)", func(cfg *config.Config, repo repository.Repository,
		lookup func(string) (string, bool), environ []string) (any, error) {
		return newFaradayWorkspace(cfg, repo, lookup, environ)
	})
	return out
}

// checkNames are the names -to may give amass export check.
func checkNames() []string {
	var names []string
	for name := range checkable() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// checkSystems checks each system named, or when none is named each that
// is set up: its settings, its stored credentials, and, for one that can
// be asked without being changed, whether it answers and takes them.
// Nothing is sent and nothing is changed: a system that can only be
// reached by sending to it (a chat channel, a SIEM's collector) is only
// made ready. It returns what it found, and the names of the systems that
// are not set up, which it left out.
func checkSystems(ctx context.Context, cfg *config.Config, repo repository.Repository,
	lookup func(string) (string, bool), environ []string, named []string) ([]CheckResult, []string, error) {
	all := checkable()
	names := named
	if len(names) == 0 {
		names = checkNames()
	}
	var out []CheckResult
	var left []string
	for _, name := range names {
		entries, ok := all[name]
		if !ok {
			return nil, nil, fmt.Errorf("%q is not a system amass export check knows: it knows %s", name,
				strings.Join(checkNames(), ", "))
		}
		for _, e := range entries {
			made, err := e.make(cfg, repo, lookup, environ)
			r := CheckResult{Name: name, Use: e.use}
			switch {
			case err != nil && cfg.ExportSettings(name) == nil && len(named) == 0:
				// neither configured nor made: not set up, and not asked about
				if !slices.Contains(left, name) {
					left = append(left, name)
				}
				continue
			case err != nil:
				r.State, r.Detail = checkNotSetUp, err.Error()
				if cfg.ExportSettings(name) != nil {
					r.State = checkProblem
				}
			default:
				r.State, r.Detail = checkReady, "set up; not contacted, since reaching it would send to it"
				if c, ok := made.(checker); ok {
					cctx, cancel := context.WithTimeout(ctx, checkTimeout)
					err := c.Check(cctx)
					cancel()
					switch {
					case errors.Is(err, errNotCheckable):
					case err != nil:
						r.State, r.Detail = checkUnreached, err.Error()
					default:
						r.State, r.Detail = checkOK, "answers, and takes the credentials"
					}
				}
			}
			out = append(out, r)
		}
	}
	return out, left, nil
}

// writeChecks says what was found, a system a line, or as JSON Lines, and
// returns an error when a system that is set up or was asked about is not
// usable, so that a script can tell.
func writeChecks(w io.Writer, format string, results []CheckResult, left []string) error {
	bad := 0
	for _, r := range results {
		if r.State == checkProblem || r.State == checkUnreached || r.State == checkNotSetUp {
			bad++
		}
	}
	if format == export.FormatJSONL || format == "json" {
		enc := json.NewEncoder(w)
		for _, r := range results {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
	} else {
		if len(results) == 0 {
			_, _ = fmt.Fprintln(w, "No system is set up in options.export, or has its secrets stored.")
		}
		for _, r := range results {
			_, _ = fmt.Fprintf(w, "%-12s %-12s %s\n", r.Name, r.State, r.Use)
			if r.Detail != "" {
				_, _ = fmt.Fprintf(w, "%-12s %-12s %s\n", "", "", r.Detail)
			}
		}
		if len(left) > 0 {
			_, _ = fmt.Fprintf(w, "Not set up: %s; name one with -to to see what it lacks.\n",
				strings.Join(left, ", "))
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d %s not usable", bad, plural(bad, "system is", "systems are"))
	}
	return nil
}

// The sources whose clients can be checked say so for them.

func (s netboxSystem) Check(ctx context.Context) error { return checkOf(ctx, s.api) }

func (s *route53Source) Check(ctx context.Context) error    { return checkOf(ctx, s.api) }
func (s *cloudflareSource) Check(ctx context.Context) error { return checkOf(ctx, s.api) }
func (s *azureDNSSource) Check(ctx context.Context) error   { return checkOf(ctx, s.api) }
func (s *googleDNSSource) Check(ctx context.Context) error  { return checkOf(ctx, s.api) }
func (s *awsIPsSource) Check(ctx context.Context) error     { return checkOf(ctx, s.api) }
func (s *azureIPsSource) Check(ctx context.Context) error   { return checkOf(ctx, s.api) }
func (s *googleIPsSource) Check(ctx context.Context) error  { return checkOf(ctx, s.api) }

// errNotCheckable is what a client that cannot be asked says.
var errNotCheckable = errors.New("it cannot be asked without being sent to")

func checkOf(ctx context.Context, api any) error {
	if c, ok := api.(checker); ok {
		return c.Check(ctx)
	}
	return errNotCheckable
}

// CheckExports checks the systems named (each that is set up, when none
// is) as amass export check does: the MCP server's operator tool and the
// command share it. lookup and environ are where the secrets' key and any
// AMASS_SECRET_ variables are read. It returns what it found, and the
// names of the systems that are not set up, which it left out.
func CheckExports(ctx context.Context, cfg *config.Config, repo repository.Repository,
	lookup func(string) (string, bool), environ []string, named []string) ([]CheckResult, []string, error) {
	return checkSystems(ctx, cfg, repo, lookup, environ, named)
}

// Usable reports whether a system checked can be used: it answered, or it
// is set up and can only be reached by sending to it.
func (r CheckResult) Usable() bool { return r.State == checkOK || r.State == checkReady }

// runCheck runs amass export check: the systems -to names, separated by
// commas, or every one that is set up.
func runCheck(ctx context.Context, cfg *config.Config, repo repository.Repository, to, format string,
	out io.Writer) error {
	var named []string
	for _, name := range strings.Split(strings.ToLower(to), ",") {
		if name = strings.TrimSpace(name); name != "" {
			named = append(named, name)
		}
	}
	results, left, err := CheckExports(ctx, cfg, repo, os.LookupEnv, os.Environ(), named)
	if err != nil {
		return err
	}
	return writeChecks(out, format, results, left)
}
