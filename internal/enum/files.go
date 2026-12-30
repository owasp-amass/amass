// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/caffix/stringset"
	"github.com/fatih/color"
	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/internal/afmt"
	"github.com/owasp-amass/amass/v6/internal/tools"
)

// Obtain parameters from provided input files
func processInputFiles(args *Args) error {
	getList := func(fp []string, name string, s *stringset.Set) error {
		for _, p := range fp {
			if p != "" {
				list, err := config.GetListFromFile(p)
				if err != nil {
					return fmt.Errorf("failed to parse the %s file %s: %v", name, p, err)
				}
				s.InsertMany(list...)
			}
		}
		return nil
	}

	if err := getList(args.Filepaths.BruteWordlist, "brute force wordlist", args.BruteWordList); err != nil {
		return err
	}
	if err := getList(args.Filepaths.AltWordlist, "alterations wordlist", args.AltWordList); err != nil {
		return err
	}
	if err := getList([]string{args.Filepaths.Blacklist}, "blacklist", args.Blacklist); err != nil {
		return err
	}
	// The names are extras to start from, so a run goes on without a file of
	// them, as when the tool that writes it found none.
	for _, p := range args.Filepaths.Names {
		if err := getList([]string{p}, "subdomain names", args.Names); err != nil {
			_, _ = afmt.R.Fprintf(color.Error, "Warning: %v; continuing without its names\n", err)
		}
	}
	if err := getList(args.Filepaths.Domains, "domain names", args.Domains); err != nil {
		return err
	}
	if err := addFromFile(args.Filepaths.Addresses, &args.Addresses); err != nil {
		return err
	}
	if err := addFromFile(args.Filepaths.CIDRs, &args.CIDRs); err != nil {
		return err
	}
	if err := getList(args.Filepaths.Resolvers, "resolver", args.Resolvers); err != nil {
		return err
	}
	return nil
}

// addFromFile adds each entry of the file, one or more to a line, to the
// flag's value, as if it were given on the command line. What follows a # is
// a comment.
func addFromFile(path string, value flag.Value) error {
	if path == "" {
		return nil
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(text), "\n") {
		line, _, _ = strings.Cut(line, "#")
		for entry := range strings.SplitSeq(line, ",") {
			if entry = strings.TrimSpace(entry); entry == "" {
				continue
			}
			if err := value.Set(entry); err != nil {
				return fmt.Errorf("%s, line %d: %w", path, i+1, err)
			}
		}
	}
	return nil
}

// probeHeaders is the -header flag: each use is one header, "Name: value".
type probeHeaders map[string]string

func (h *probeHeaders) String() string { return "" }

func (h *probeHeaders) Set(s string) error {
	name, value, _ := strings.Cut(s, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if err := config.CheckProbeHeader(name, value); err != nil {
		return err
	}
	if *h == nil {
		*h = probeHeaders{}
	}
	(*h)[http.CanonicalHeaderKey(name)] = value
	return nil
}

func selectLogger(dir, logfile string) (*slog.Logger, error) {
	l, err := tools.NewSyslogLogger()
	if err == nil {
		return l, nil
	}
	return tools.NewFileLogger(dir, logfile)
}
