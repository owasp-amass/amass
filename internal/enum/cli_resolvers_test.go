// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"flag"
	"sort"
	"testing"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/config"
)

func TestResolverFlagsBindSeparately(t *testing.T) {
	args := Args{
		AltWordList:       stringset.New(),
		AltWordListMask:   stringset.New(),
		BruteWordList:     stringset.New(),
		BruteWordListMask: stringset.New(),
		Blacklist:         stringset.New(),
		Domains:           stringset.New(),
		Excluded:          stringset.New(),
		Included:          stringset.New(),
		Names:             stringset.New(),
		Resolvers:         stringset.New(),
		TrustedResolvers:  stringset.New(),
	}

	fs := NewFlagset(&args, flag.ContinueOnError)
	if err := fs.Parse([]string{"-r", "10.0.0.1,10.0.0.2", "-tr", "192.168.1.10"}); err != nil {
		t.Fatalf("Parse() failed: %v", err)
	}

	cfg := config.NewConfig()
	if err := args.OverrideConfig(cfg); err != nil {
		t.Fatalf("OverrideConfig() failed: %v", err)
	}

	sort.Strings(cfg.Resolvers)
	if len(cfg.Resolvers) != 2 || cfg.Resolvers[0] != "10.0.0.1" || cfg.Resolvers[1] != "10.0.0.2" {
		t.Fatalf("cfg.Resolvers = %v, want [10.0.0.1 10.0.0.2]", cfg.Resolvers)
	}
	if len(cfg.TrustedResolvers) != 1 || cfg.TrustedResolvers[0] != "192.168.1.10" {
		t.Fatalf("cfg.TrustedResolvers = %v, want [192.168.1.10]", cfg.TrustedResolvers)
	}
}
