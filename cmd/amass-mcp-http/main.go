// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	dnssd "github.com/owasp-amass/amass/v6/engine/plugins/service_discovery/dns"
	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/ai/mcp"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	"github.com/owasp-amass/amass/v6/internal/review"
	"github.com/owasp-amass/amass/v6/internal/secrets"
	"github.com/owasp-amass/amass/v6/internal/tools"
	"github.com/owasp-amass/amass/v6/internal/vuln"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "amass-mcp-http:", amasshttp.Scrub(err.Error()))
		os.Exit(1)
	}
}

func run() error {
	cfgFile := flag.String("config", "", "Amass configuration (default: the one the other commands use)")
	dataDir := flag.String("dir", "", "Amass data directory: the local database, the configuration and the tokens")
	addr := flag.String("listen", mcp.LocalAddress, "Address and port to listen on")
	flag.Usage = func() {
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags]\n\nServes the Amass web interface (amass viz prints "+
			"a link to it) and the MCP tools for AI assistants, until it is interrupted.\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	dir, err := prepareDirectory(*dataDir, *cfgFile)
	if err != nil {
		return err
	}
	lens.VulnDataPath = func() string { return vuln.PathIn(dir) }
	token, opToken, err := tokens(os.Getenv, dir)
	if err != nil {
		return err
	}

	cfg := config.NewConfig()
	if err := config.AcquireConfig(dir, *cfgFile, cfg); err != nil {
		return fmt.Errorf("load Amass config: %w", err)
	}

	repo, err := tools.OpenGraphDatabase(cfg)
	if err != nil {
		return err
	}

	defer func() { _ = repo.Close() }()
	// the model keys this server was not given are read from the secrets
	// store, so its models work without the variables exported
	if set, err := secrets.LoadModelKeys(repo, cfg, os.LookupEnv, os.Setenv); err != nil {
		fmt.Fprintln(os.Stderr, "mcp: a stored model key could not be read:", amasshttp.Scrub(err.Error()))
	} else if len(set) > 0 {
		fmt.Fprintln(os.Stderr, "mcp: model keys read from the secrets store:", strings.Join(set, ", "))
	}
	// models served here read document text only when the user shares it
	g := oamrepo.New(repo, cfg)
	g.WithholdDocumentText = !cfg.AI.DocumentsShared()
	server := mcp.NewHTTPServer(ai.ToolRunner{
		Graph:   g,
		Catalog: oamrepo.Catalog{},
		Limits:  graph.DefaultLimits(),
		// The vendors lens reports TXT tokens the DNS-SD plugin does not know.
		KnownVerification: dnssd.IsVerificationRecord,
	}, token)
	// The config assistant reads this file, and writes it in operator mode.
	server.ConfigFile = cfg.Filepath
	// The tools that aim other tools are held to the engagement's scope
	// file the loaded configuration names, read again for every call.
	server.Scope = mcp.ConfiguredScope(cfg.Filepath)
	// The ownership-gap answer uses the trained attribution model, if one has
	// been trained on the review journal.
	var journal *review.Journal
	if _, path, err := cfg.AIAttribution(os.LookupEnv); err == nil {
		journal = review.OpenJournal(path, repo)
		if scorer, err := ai.LoadAttributionScorer(journal); err != nil {
			return fmt.Errorf("load attribution model: %w", err)
		} else {
			server.Runner.Attribution = scorer
		}
	}

	// Interactive drawings are served at links the visualize tool returns;
	// the correlation view reads the review journal's scope expansions.
	public := publicURL(os.Getenv("AMASS_MCP_PUBLIC_URL"), *addr)
	if public != "" {
		// with a page's details the explorer shows the screenshot the
		// CROWler took of it, read from the folder options.crowler names
		// in the configuration file as it is when the page is shown
		server.Viz = &mcp.VizLinks{BaseURL: public, Runner: server.Runner, Journal: journal,
			Screenshots: func() string { return config.CROWlerImagesOf(cfg.Filepath) }}
	}

	// Operator mode: a second, different token unlocks the tools that start
	// enumerations, review proposals and manage data sources.
	if opToken != "" {
		op, release, err := mcp.NewOperator(cfg, g, mcp.OperatorOptions{
			Dir:                 dir,
			ConfigFile:          cfg.Filepath,
			RunJournal:          cmp.Or(os.Getenv("AMASS_MCP_RUN_JOURNAL"), filepath.Join(dir, "enumerations.jsonl")),
			WatchFile:           cmp.Or(os.Getenv("AMASS_MCP_WATCHES"), filepath.Join(dir, "watches.json")),
			PublicURL:           public,
			ApprovalsFile:       os.Getenv("AMASS_MCP_APPROVALS"),
			RequireConfirmation: os.Getenv("AMASS_MCP_REQUIRE_CONFIRMATION") == "true",
		})
		if err != nil {
			return fmt.Errorf("operator mode: %w", err)
		}

		defer release()
		server.OperatorToken, server.Operator = opToken, op
		// the explorer decides proposals a user confirms there, for links
		// drawn through the operator's connection
		if server.Viz != nil {
			server.Viz.Operator = op
		}
		fmt.Fprintln(os.Stderr, "mcp: operator mode enabled for the operator token")
		if cfg.AI.DocumentModelEnabled() {
			// unguarded: it only prints what the document model's settings lack
			go func() {
				for _, w := range ai.DocumentContextWarnings(context.Background(), cfg.AI.Documents) {
					fmt.Fprintln(os.Stderr, "mcp: document model:", w)
				}
			}()
		}
	}

	httpServer := &http.Server{
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// unguarded: it waits for the end of the program and closes what is open
	go func() {
		<-ctx.Done()
		timeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(timeout)
	}()
	if os.Getenv(vulnRefreshEnv) != "off" {
		// unguarded: the program cannot do its work without this loop; a panic
		// in it stops the program, where it is seen
		go refreshVulnerabilities(ctx, lens.VulnDataPath())
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "mcp: authenticated read-only HTTP listener enabled on", ln.Addr())
	if public != "" && os.Getenv("AMASS_MCP_PUBLIC_URL") == "" {
		fmt.Fprintln(os.Stderr, "mcp: amass viz prints a link that opens the web interface")
	}
	err = httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// prepareDirectory makes the Amass data directory, the one given or else the
// default, and returns it. The tokens are kept there whichever configuration
// is used; without one, a first run finds its configuration made, as for the
// amass command.
func prepareDirectory(given, cfgFile string) (string, error) {
	if err := tools.CreateOutputDirectory(given); err != nil {
		return "", err
	}
	dir := config.OutputDirectory(given)
	if cfgFile == "" {
		if err := tools.CreateDefaultConfigFiles(dir); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// minTokenLength is the shortest bearer token accepted.
const minTokenLength = 32

// publicURL is the address browsers reach the server at: the one given, or
// else its own when it listens on this computer alone. "" turns the links off.
func publicURL(given, addr string) string {
	if given != "" {
		return given
	}
	if host, _, err := net.SplitHostPort(addr); err == nil && config.LoopbackHost(host) {
		return "http://" + addr
	}
	return ""
}

// tokens returns the read-only bearer token and the optional operator token
// of the environment, or those kept in dir when it names neither. Each must be
// a strong random secret, and the operator token must differ from the
// read-only one so that it alone unlocks the operator tools.
func tokens(getenv func(string) string, dir string) (string, string, error) {
	if getenv(mcp.TokenEnv) == "" && getenv(mcp.OperatorTokenEnv) == "" {
		token, err := mcp.KeepToken(dir, mcp.TokenEnv)
		if err != nil {
			return "", "", err
		}
		opToken, err := mcp.KeepToken(dir, mcp.OperatorTokenEnv)
		return token, opToken, err
	}

	token := getenv(mcp.TokenEnv)
	if len(token) < minTokenLength {
		return "", "", errors.New("AMASS_MCP_TOKEN must be a strong random secret (at least 32 characters)")
	}
	opToken := getenv(mcp.OperatorTokenEnv)
	if opToken != "" && (len(opToken) < minTokenLength || opToken == token) {
		return "", "", errors.New("AMASS_MCP_OPERATOR_TOKEN must be a strong random secret (at least 32 " +
			"characters) different from AMASS_MCP_TOKEN")
	}
	return token, opToken, nil
}

// vulnRefreshEnv set to "off" stops the daily vulnerability data refresh.
const vulnRefreshEnv = "AMASS_MCP_VULN_REFRESH"

// refreshVulnerabilities keeps the vulnerable lens's data current: it is
// refreshed once a day, and when the catalog gains products.
func refreshVulnerabilities(ctx context.Context, path string) {
	vuln.KeepFresh(ctx, path, os.Getenv("NVD_API_KEY"), 24*time.Hour, func(format string, args ...any) {
		fmt.Fprintln(os.Stderr, "mcp:", amasshttp.Scrub(fmt.Sprintf(format, args...)))
	})
}
