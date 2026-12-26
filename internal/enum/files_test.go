// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// files returns what the input files named by the arguments give.
func files(t *testing.T, clArgs ...string) (Args, error) {
	t.Helper()
	args := NewArgs()
	if err := NewFlagset(&args, flag.ContinueOnError).Parse(clArgs); err != nil {
		t.Fatal(err)
	}
	return args, processInputFiles(&args)
}

// A run goes on without a file of names that is missing or empty, with those
// of the others; a missing file of domains stops it, as what to enumerate is
// not known.
func TestNamesFilesAreOptional(t *testing.T) {
	dir := t.TempDir()
	empty, names, missing := filepath.Join(dir, "empty.txt"), filepath.Join(dir, "names.txt"), filepath.Join(dir, "missing.txt")
	for path, text := range map[string]string{empty: "", names: "www.example.com\nvpn.example.com\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	args, err := files(t, "-nf", empty, "-nf", missing, "-nf", names)
	if err != nil {
		t.Fatal(err)
	}
	got := args.Names.Slice()
	slices.Sort(got)
	if !slices.Equal(got, []string{"vpn.example.com", "www.example.com"}) {
		t.Errorf("names = %v", got)
	}
	if _, err := files(t, "-df", missing); err == nil {
		t.Error("a missing file of domains was accepted")
	}
}

// Ports and autonomous systems that cannot exist are refused.
func TestImpossibleNumbersAreRefused(t *testing.T) {
	for _, clArgs := range [][]string{{"-asn", "-64496"}, {"-asn", "4294967296"}, {"-p", "0"}, {"-p", "80,70000"},
		{"-p", "90-80"}, {"-addr", "192.0.2.1-300"}} {
		args := NewArgs()
		fs := NewFlagset(&args, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		if err := fs.Parse(clArgs); err == nil {
			t.Errorf("%v was accepted", clArgs)
		}
	}
	args := NewArgs()
	if err := NewFlagset(&args, flag.ContinueOnError).Parse([]string{"-asn", "AS64496,64497", "-p", "443,8000-8001"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(args.ASNs, []int{64496, 64497}) || !slices.Equal(args.Ports, []int{443, 8000, 8001}) {
		t.Errorf("AS numbers = %v, ports = %v", args.ASNs, args.Ports)
	}
}

func TestAddressesAndNetworksFromFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	args := NewArgs()
	args.CIDRs = nil
	args.Filepaths.Addresses = write("addrs", "# the web servers\n198.51.100.4\r\n\n203.0.113.1-3 # the VPN\n")
	args.Filepaths.CIDRs = write("nets", "198.51.100.0/28, 203.0.113.0/28\n2001:db8::/48\n")
	if err := processInputFiles(&args); err != nil {
		t.Fatal(err)
	}
	if len(args.Addresses) != 4 || len(args.CIDRs) != 3 {
		t.Errorf("addresses %v, networks %v; want 4 and 3", args.Addresses, args.CIDRs)
	}

	args.Filepaths.CIDRs = write("bad", "198.51.100.0/28\nexample.com\n")
	if err := processInputFiles(&args); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a line that is no network gave %v, want an error naming it", err)
	}
	args.Filepaths.CIDRs = filepath.Join(dir, "none")
	if err := processInputFiles(&args); err == nil {
		t.Error("a missing file gave no error")
	}
}

func TestHeaderFlag(t *testing.T) {
	args := NewArgs()
	fs := NewFlagset(&args, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse([]string{"-header", "x-bug-bounty: tester, of example.com", "-header", "User-Agent: a:b",
		"-rate", "0.5"}); err != nil {
		t.Fatal(err)
	}
	conf := config.NewConfig()
	if err := args.OverrideConfig(conf); err != nil {
		t.Fatal(err)
	}
	h, err := conf.ProbeHeaders()
	if err != nil || h["X-Bug-Bounty"] != "tester, of example.com" || h["User-Agent"] != "a:b" {
		t.Errorf("headers = %v, %v", h, err)
	}
	if n, err := conf.ProbeRate(); err != nil || n != 0.5 {
		t.Errorf("rate = %v, %v", n, err)
	}
	for _, bad := range []string{"tester", "Host: www.example.org", "X-Id:"} {
		if fs.Parse([]string{"-header", bad}) == nil {
			t.Errorf("the header %q was accepted", bad)
		}
	}
}
