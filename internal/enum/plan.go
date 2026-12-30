// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// planned is how many values a line of the plan lists before it only counts
// the rest.
const planned = 20

// printPlan writes what an enumeration with the configuration would do:
// where it starts, how far it may go, and whom it asks and contacts. It
// sends nothing.
func printPlan(w io.Writer, cfg *config.Config) {
	line := func(what, value string) {
		if value != "" {
			_, _ = fmt.Fprintf(w, "  %-18s %s\n", what, value)
		}
	}

	kind := "a passive"
	if cfg.Active {
		kind = "an active"
	}
	_, _ = fmt.Fprintf(w, "Without -plan, this starts %s enumeration. Nothing has been sent.\n\nStarts from\n", kind)
	scopeLines(line, cfg.SeedScope())
	line("Names", listed(cfg.ProvidedNames))
	if cfg.SeedScope() != cfg.Scope {
		_, _ = fmt.Fprintln(w, "\nStays in scope of")
		scopeLines(line, cfg.Scope)
	}

	_, _ = fmt.Fprintln(w, "\nGoes as far as")
	if cfg.Widens() {
		line("Scope", "may grow by the domains and networks found to belong to the same organization")
	} else {
		line("Scope", "stays as given")
	}
	line("Never investigates", listed(cfg.Scope.Blacklist))

	_, _ = fmt.Fprintln(w, "\nAsks")
	sources, keyed := asked(cfg)
	line("Data sources", sources)
	line("", keyed)
	line("Leaves out", listed(cfg.SourceFilter.Exclude))
	resolvers := "the default public resolvers"
	if given := append(slices.Clone(cfg.Resolvers), cfg.TrustedResolvers...); len(given) > 0 {
		resolvers = listed(given)
	}
	line("DNS", "through "+resolvers)
	if cfg.BruteForcing {
		where := "each domain"
		if cfg.Recursive {
			where += " and each subdomain found to hold names"
		}
		line("", fmt.Sprintf("for %d guessed names below %s", len(cfg.BruteWords()), where))
	}
	if cfg.Alterations {
		line("", "for altered forms of the names found")
	}

	_, _ = fmt.Fprintln(w, "\nContacts the target")
	var questions []string
	if cfg.Active {
		questions = append(questions, "for a transfer of each domain's zone")
	}
	if cfg.Widens() {
		questions = append(questions, "one question each to weigh a domain that may be added")
	}
	if !cfg.Active {
		line("Hosts", "none")
	} else {
		line("Hosts", "every one in scope, on "+portsOf(cfg))
		if cfg.ProbesDefaultPorts() {
			line("", "and on the ports Shodan reports, when it has a key")
		}
		if cfg.CROWler != nil && cfg.CROWler.Problem == "" {
			line("Web pages", "also read by the CROWler")
		}
		if n, err := cfg.ProbeRate(); err == nil && n > 0 {
			line("At most", strconv.FormatFloat(n, 'f', -1, 64)+" requests a second")
		}
		if h, err := cfg.ProbeHeaders(); err == nil && len(h) > 0 {
			line("With", "the HTTP header "+strings.Join(slices.Sorted(maps.Keys(h)), ", "))
		}
		line("Through", hidden(cfg.ActiveRoute))
		line("UDP through", cfg.ActiveUDPRoute)
	}
	if len(questions) > 0 {
		line("Name servers", "asked "+strings.Join(questions, ", and "))
	}
	line("From", cfg.Interface)
	_, _ = fmt.Fprintf(w, "\nRuns on the engine at %s\n", hidden(engineURL(cfg)))
}

// scopeLines writes the entries of a scope, a line for each kind.
func scopeLines(line func(what, value string), s *config.Scope) {
	line("Domains", listed(s.Domains))
	line("Organizations", listed(s.Organizations))
	line("Addresses", listed(texts(s.Addresses, net.IP.String)))
	line("Networks", listed(texts(s.CIDRs, (*net.IPNet).String)))
	line("AS numbers", listed(texts(s.ASNs, strconv.Itoa)))
	line("Phones", listed(s.Phones))
	line("Street addresses", listed(s.StreetAddresses))
}

// asked says how many data sources a run asks, or which when they were
// chosen, and how many of them need a key.
func asked(cfg *config.Config) (sources, keyed string) {
	keys := plugins.KeyedSources()
	var names []string
	var needs int
	for _, name := range plugins.PluginNames() {
		if semantics.IsDataSource(name) && cfg.SourceFilter.Allows(name) {
			names = append(names, name)
			if _, ok := keys[name]; ok {
				needs++
			}
		}
	}

	sources = strconv.Itoa(len(names))
	if len(cfg.SourceFilter.Include) > 0 {
		sources = listed(names)
	}
	if needs > 0 {
		keyed = fmt.Sprintf("%d of them only with a key ('amass secrets list' shows those stored)", needs)
	}
	return sources, keyed
}

// portsOf says which ports an active run probes.
func portsOf(cfg *config.Config) string {
	ports := cfg.Scope.Ports
	if len(ports) == 0 {
		ports = config.DefaultPorts
	}
	if len(ports) == 1 {
		return "port " + strconv.Itoa(ports[0])
	}
	return fmt.Sprintf("%d ports: %s", len(ports), listed(texts(ports, strconv.Itoa)))
}

func texts[T any](items []T, text func(T) string) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = text(item)
	}
	return out
}

// listed joins the values, counting those past the first planned.
func listed(values []string) string {
	if len(values) > planned {
		return strings.Join(values[:planned], ", ") + fmt.Sprintf(" and %d more", len(values)-planned)
	}
	return strings.Join(values, ", ")
}

// hidden is a URL without the password it may carry.
func hidden(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		return u.Redacted()
	}
	return raw
}
