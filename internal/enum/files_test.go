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
	"testing"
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
