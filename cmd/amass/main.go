// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// In-depth Attack Surface Mapping and Asset Discovery
//
//	+----------------------------------------------------------------------------+
//	| ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░  OWASP Amass  ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ |
//	+----------------------------------------------------------------------------+
//	|      .+++:.            :                             .+++.                 |
//	|    +W@@@@@@8        &+W@#               o8W8:      +W@@@@@@#.   oW@@@W#+   |
//	|   &@#+   .o@##.    .@@@o@W.o@@o       :@@#&W8o    .@#:  .:oW+  .@#+++&#&   |
//	|  +@&        &@&     #@8 +@W@&8@+     :@W.   +@8   +@:          .@8         |
//	|  8@          @@     8@o  8@8  WW    .@W      W@+  .@W.          o@#:       |
//	|  WW          &@o    &@:  o@+  o@+   #@.      8@o   +W@#+.        +W@8:     |
//	|  #@          :@W    &@+  &@+   @8  :@o       o@o     oW@@W+        oW@8    |
//	|  o@+          @@&   &@+  &@+   #@  &@.      .W@W       .+#@&         o@W.  |
//	|   WW         +@W@8. &@+  :&    o@+ #@      :@W&@&         &@:  ..     :@o  |
//	|   :@W:      o@# +Wo &@+        :W: +@W&o++o@W. &@&  8@#o+&@W.  #@:    o@+  |
//	|    :W@@WWWW@@8       +              :&W@@@@&    &W  .o#@@W&.   :W@WWW@@&   |
//	|      +o&&&&+.                                                    +oooo.    |
//	+----------------------------------------------------------------------------+
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path"
	"time"

	"github.com/fatih/color"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	"github.com/owasp-amass/amass/v5/internal/ai"
	aicli "github.com/owasp-amass/amass/v5/internal/ai/cli"
	ae "github.com/owasp-amass/amass/v5/internal/amass_engine"
	"github.com/owasp-amass/amass/v5/internal/assoc"
	"github.com/owasp-amass/amass/v5/internal/enum"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	secretscli "github.com/owasp-amass/amass/v5/internal/secrets/cli"
	"github.com/owasp-amass/amass/v5/internal/tools"
	vizcli "github.com/owasp-amass/amass/v5/internal/viz/cli"
	vulncli "github.com/owasp-amass/amass/v5/internal/vuln/cli"
)

const (
	usageMsg string = "[ai|assoc|completion|db|engine|enum|export|lens|review|secrets|viz|vuln-update] [options]"
)

type Args struct {
	Help    bool
	Version bool
}

type subDesc struct {
	Name        string
	Description string
}

var subcommands = []subDesc{
	{"ai", aicli.Description},
	{"assoc", assoc.Description},
	{"completion", completionDescription},
	{"db", lenscli.DBDescription},
	{"engine", ae.Description},
	{"enum", enum.Description},
	{"export", lenscli.ExportDescription},
	{"lens", lenscli.LensDescription},
	{"reconcile", lenscli.ReconcileDescription},
	{"review", lenscli.ReviewDescription},
	{"secrets", secretscli.Description},
	{"viz", vizcli.Description},
	{"vuln-update", vulncli.Description},
}

func main() {
	// amass db orgs-as-people records the name classifier's advice; lens/cli
	// cannot import internal/ai itself
	lenscli.OrgNamedAdvice = ai.OrgNamedAdvice

	var args Args
	fs := flag.NewFlagSet("amass", flag.ContinueOnError)

	fs.BoolVar(&args.Help, "h", false, "Show the program usage message")
	fs.BoolVar(&args.Help, "help", false, "Show the program usage message")
	fs.BoolVar(&args.Version, "version", false, "Print the Amass version number")

	defaultBuf := new(bytes.Buffer)
	fs.SetOutput(defaultBuf)

	var usage = func() {
		afmt.PrintBanner()
		_, _ = afmt.G.Fprintf(color.Error, "Usage: %s %s\n\n", path.Base(os.Args[0]), usageMsg)

		if args.Help {
			fs.PrintDefaults()
			_, _ = afmt.G.Fprintln(color.Error, defaultBuf.String())
			_, _ = afmt.G.Fprintf(color.Error, "Subcommands: \n\n")
			for _, sub := range subcommands {
				_, _ = afmt.G.Fprintf(color.Error, "\t%-11s\t%s\n", sub.Name, sub.Description)
			}
			_, _ = afmt.G.Fprintln(color.Error)
			return
		}

		_, _ = afmt.G.Fprintln(color.Error, "Use the -h or --help flag to see the flags and subcommands")
		_, _ = afmt.G.Fprintf(color.Error, "\nThe Amass Discord server can be found here: %s\n\n", afmt.DiscordInvitation)
	}

	if len(os.Args) < 2 {
		usage()
		return
	}
	// completion writes nothing and needs no output directory
	if runCompletion(os.Args[1:]) {
		return
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		usage()
		_, _ = afmt.R.Fprintf(color.Error, "%v\n", err)
		os.Exit(1)
	}
	if args.Help {
		usage()
		return
	}
	if args.Version {
		_, _ = afmt.G.Fprintf(color.Error, "%s\n", afmt.Version)
		return
	}
	// viz asks the MCP server for a link and needs no output directory
	if os.Args[1] == "viz" {
		vizcli.CLIWorkflow(path.Base(os.Args[0])+" viz", os.Args[2:])
		return
	}

	// Ensure the output directory exists
	if err := tools.CreateOutputDirectory(""); err != nil {
		_, _ = afmt.R.Fprintf(color.Error, "Failed to create the output directory: %v\n", err)
		os.Exit(1)
	}

	dir := config.OutputDirectory("")
	if dir == "" {
		_, _ = afmt.R.Fprintln(color.Error, "failed to obtain the path for the output directory")
		os.Exit(1)
	}

	// Ensure the default config files exist
	if err := tools.CreateDefaultConfigFiles(dir); err != nil {
		_, _ = afmt.R.Fprintf(color.Error, "Failed to create the default config files: %v\n", err)
		os.Exit(1)
	}

	cmdName := fmt.Sprintf("%s %s", path.Base(os.Args[0]), os.Args[1])
	switch os.Args[1] {
	case "ai":
		aicli.CLIWorkflow(cmdName, os.Args[2:])
	case "assoc":
		assoc.CLIWorkflow(cmdName, os.Args[2:])
	case "engine":
		if engineIsRunning() {
			_, _ = afmt.R.Fprintf(color.Error, "The Amass engine is already running.\n")
			os.Exit(1)
		}

		ae.CLIWorkflow(cmdName, os.Args[2:])
	case "enum":
		// The engine must be started before running the enum command, unless
		// the command only prints its usage or the data sources
		if enum.NeedsEngine(os.Args[2:]) && !engineIsRunning() {
			engineArgs, err := enum.EngineArgs(os.Args[2:])
			if err == nil {
				err = startEngine(engineArgs)
			}
			if err != nil {
				_, _ = afmt.R.Fprintf(color.Error, "Failed to start the Amass engine: %v\n", err)
				os.Exit(1)
			}
			// Give the engine time to start
			if err := waitForEngineResponse(); err != nil {
				_, _ = afmt.R.Fprintf(color.Error, "The Amass engine did not respond: %v\n", err)
				os.Exit(1)
			}
		}

		enum.CLIWorkflow(cmdName, os.Args[2:])
	case "db":
		lenscli.DBWorkflow(cmdName, os.Args[2:])
	case "export":
		lenscli.ExportWorkflow(cmdName, os.Args[2:])
	case "lens":
		lenscli.LensWorkflow(cmdName, os.Args[2:])
	case "reconcile":
		lenscli.ReconcileWorkflow(cmdName, os.Args[2:])
	case "review":
		lenscli.ReviewWorkflow(cmdName, os.Args[2:])
	case "secrets":
		secretscli.CLIWorkflow(cmdName, os.Args[2:])
	case "vuln-update":
		vulncli.CLIWorkflow(cmdName, os.Args[2:])
	default:
		usage()
		_, _ = afmt.R.Fprintf(color.Error, "subcommand provided but not defined: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func waitForEngineResponse() error {
	t := time.NewTicker(time.Second)
	defer t.Stop()

	for range 60 {
		<-t.C
		if engineIsRunning() {
			return nil
		}
	}
	return fmt.Errorf("the Amass engine did not respond within the timeout period")
}
