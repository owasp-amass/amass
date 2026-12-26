// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"flag"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// sourceFilter is what the arguments of amass enum make of the configuration.
func sourceFilter(t *testing.T, clArgs ...string) (config.SourceFilter, error) {
	t.Helper()
	args := NewArgs()
	fs := NewFlagset(&args, flag.ContinueOnError)
	if err := fs.Parse(clArgs); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewConfig()
	err := cfg.UpdateConfig(args)
	return cfg.SourceFilter, err
}

// -include and -exclude take the names -list-sources prints, in any case,
// separated by commas or given again.
func TestIncludeAndExcludeSetTheSourceFilter(t *testing.T) {
	f, err := sourceFilter(t, "-d", "example.com", "-include", "CRT.sh,dns", "-include", "sec-edgar", "-exclude", "Chaos")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Include, []string{"DNS", "SEC-EDGAR", "crt.sh"}) || !slices.Equal(f.Exclude, []string{"Chaos"}) {
		t.Errorf("filter = %+v", f)
	}
	if f, err := sourceFilter(t, "-d", "example.com"); err != nil || len(f.Keys()) != 0 {
		t.Errorf("without the flags, filter = %+v, %v", f, err)
	}
}

// A name no source has stops the command: ignored, it would let the source
// run that it was to keep out.
func TestUnknownSourceNamesAreRefused(t *testing.T) {
	for _, flagName := range []string{"-include", "-exclude"} {
		_, err := sourceFilter(t, "-d", "example.com", flagName, "crt.sh,Choas")
		if err == nil || !strings.Contains(err.Error(), flagName) || !strings.Contains(strings.ToLower(err.Error()), "choas") {
			t.Errorf("%s with a misspelled name gave %v", flagName, err)
		}
	}
}
