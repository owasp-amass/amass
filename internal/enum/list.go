// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/owasp-amass/amass/v6/config"
	client "github.com/owasp-amass/amass/v6/engine/api/client/v1"
	"github.com/owasp-amass/amass/v6/engine/plugins"
	"github.com/owasp-amass/amass/v6/internal/afmt"
	"github.com/owasp-amass/amass/v6/internal/secrets"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// NeedsEngine reports whether the enum arguments start an enumeration, which
// needs the engine running. Printing the usage, the data sources or a plan does
// not, listing the engine's enumerations asks the engine that is running, and
// arguments that fail to parse need none, since the command only reports the
// error.
func NeedsEngine(clArgs []string) bool {
	if len(clArgs) == 0 {
		return false
	}

	args := NewArgs()
	fs := NewFlagset(&args, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(clArgs); err != nil {
		return false
	}

	return !args.Help && !args.Options.ListSources && !args.Options.ListSessions && !args.Options.Plan
}

// EngineArgs returns the arguments an engine started for the enum arguments
// takes from them: the directory, so that the engine keeps the enumeration's
// database where the enumeration was told to.
func EngineArgs(clArgs []string) ([]string, error) {
	args := NewArgs()
	fs := NewFlagset(&args, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(clArgs); err != nil {
		return nil, err
	}
	if args.Filepaths.Directory == "" {
		return nil, nil
	}

	dir, err := filepath.Abs(args.Filepaths.Directory)
	if err != nil {
		return nil, err
	}
	return []string{"-dir", dir}, nil
}

// dataDirNotice tells where the engine keeps the enumeration's local database
// when that is not dir, as with an engine started earlier for another one.
func dataDirNotice(engineDir, dir string) string {
	if engineDir == "" {
		return ""
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if dir == filepath.Clean(engineDir) {
		return ""
	}
	theirs, err := os.Stat(engineDir)
	if ours, oerr := os.Stat(dir); err == nil && oerr == nil && os.SameFile(theirs, ours) {
		return ""
	}
	return fmt.Sprintf("The running engine keeps this enumeration's database in %s on its host, not in %s. "+
		"To read it, use that directory as -dir.", engineDir, dir)
}

// pluginNames returns the names given to a flag as the engine's plugins spell
// theirs, sorted. A name no plugin has is an error: left out, a misspelled one
// would let the source run that it was to keep from running.
func pluginNames(flagName string, given []string) ([]string, error) {
	if len(given) == 0 {
		return nil, nil
	}

	known := plugins.PluginNames()
	var names, unknown []string
	for _, g := range given {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if i := slices.IndexFunc(known, func(k string) bool { return strings.EqualFold(k, g) }); i >= 0 {
			names = append(names, known[i])
		} else {
			unknown = append(unknown, g)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("%s: no data source is named %s; amass enum -list-sources prints the names",
			flagName, strings.Join(unknown, " or "))
	}
	slices.Sort(names)
	return names, nil
}

// printDataSources writes the engine's data sources, one per line, and then
// its other plugins, which work on what the sources find. A data source that
// needs credentials shows the fields it reads, and whether the environment
// gives them; credentials in the database's encrypted store are listed by
// 'amass secrets list'.
func printDataSources(w io.Writer, environ []string) {
	keyed := plugins.KeyedSources()
	fromEnv, _ := secrets.Sources(nil, environ)

	var needs int
	list := func(names []string) {
		for _, name := range names {
			fields, ok := keyed[name]
			switch {
			case !ok:
				_, _ = fmt.Fprintln(w, name)
			case len(fromEnv[secrets.SourceKey(name)]) > 0:
				_, _ = fmt.Fprintf(w, "%-30s %s\n", name, afmt.G.Sprint("credentials in the environment"))
			default:
				needs++
				_, _ = fmt.Fprintf(w, "%-30s %s\n", name, afmt.Y.Sprint("needs "+strings.Join(fields, ", ")))
			}
		}
	}

	var sources, others []string
	for _, name := range plugins.PluginNames() {
		if semantics.IsDataSource(name) {
			sources = append(sources, name)
		} else {
			others = append(others, name)
		}
	}
	_, _ = fmt.Fprintln(w, "Data sources:")
	list(sources)
	_, _ = fmt.Fprintln(w, "\nOther plugins, which work on what the sources find:")
	list(others)

	_, _ = afmt.Y.Fprintf(color.Error, "\n%d data sources and %d other plugins, %d needing credentials the environment "+
		"does not give ('amass secrets list' shows those in the database)\n", len(sources), len(others), needs)
}

// engineURL is the engine the client talks to: the -engine flag or the
// configuration's engine_api, or the default.
func engineURL(cfg *config.Config) string {
	if cfg != nil && cfg.EngineAPI != nil && cfg.EngineAPI.URL != "" {
		return cfg.EngineAPI.URL
	}
	return config.DefaultEngineURL()
}

// engineWait is how long a client waits for the engine to answer before it
// gives up. In Docker Compose the client does not depend on the engine's
// container, so starting a client never recreates a running engine (which
// would end every enumeration on it); a client started with the stack waits
// here for the engine instead.
const engineWait = 2 * time.Minute

// engineRetry is the time between a waiting client's health checks.
var engineRetry = 2 * time.Second

// waitForEngine reports whether the engine at url answers within wait,
// telling w once that the client is waiting.
func waitForEngine(c *client.Client, url string, wait time.Duration, w io.Writer) bool {
	deadline := time.Now().Add(wait)
	for told := false; ; told = true {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ok := c.HealthCheck(ctx)
		cancel()
		if ok {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		if !told {
			_, _ = fmt.Fprintf(w, "Waiting for the engine at %s to answer\n", url)
		}
		time.Sleep(engineRetry)
	}
}

// printSessions writes the enumerations running on the engine: each
// session's token, the registered domains in its scope and its progress.
func printSessions(cfg *config.Config, w io.Writer) error {
	c, err := client.NewClient(engineURL(cfg))
	if err != nil {
		return err
	}
	defer c.Close()
	// the address without any credentials the engine URL carries
	url := c.Address()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if !c.HealthCheck(ctx) {
		return fmt.Errorf("no engine answers at %s", url)
	}
	tokens, err := c.ListSessions(ctx)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		_, _ = fmt.Fprintf(w, "No enumerations are running on the engine at %s\n", url)
		return nil
	}

	for _, token := range tokens {
		line := token.String()
		if assets, err := c.SessionScope(ctx, token, oam.FQDN); err == nil {
			var domains []string
			for _, a := range assets {
				if fqdn, ok := a.(*oamdns.FQDN); ok {
					domains = append(domains, fqdn.Name)
				}
			}
			sort.Strings(domains)
			if len(domains) > 3 {
				domains = append(domains[:3], fmt.Sprintf("and %d more", len(domains)-3))
			}
			if len(domains) > 0 {
				line += "  " + strings.Join(domains, ", ")
			}
		}
		if st, err := c.SessionStats(ctx, token); err == nil && st != nil {
			line += fmt.Sprintf("  (%d of %d work items done)", st.WorkItemsCompleted, st.WorkItemsTotal)
		}
		_, _ = fmt.Fprintln(w, line)
	}
	_, _ = afmt.Y.Fprintf(color.Error, "\n%d enumeration(s) on the engine at %s\n", len(tokens), url)
	return nil
}
