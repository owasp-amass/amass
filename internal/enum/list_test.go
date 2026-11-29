// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"bytes"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

func TestNeedsEngine(t *testing.T) {
	cases := map[string]struct {
		args []string
		want bool
	}{
		"no arguments":  {nil, false},
		"list":          {[]string{"-list"}, false},
		"list sources":  {[]string{"-list-sources"}, false},
		"list with dir": {[]string{"-dir", "/tmp/x", "-list-sources"}, false},
		"help":          {[]string{"-h"}, false},
		"bad flag":      {[]string{"-nosuchflag"}, false},
		"domain":        {[]string{"-d", "example.com"}, true},
		"active domain": {[]string{"-active", "-d", "example.com"}, true},
	}
	for name, c := range cases {
		if got := NeedsEngine(c.args); got != c.want {
			t.Errorf("%s: NeedsEngine(%v) = %v, want %v", name, c.args, got, c.want)
		}
	}
}

func TestPrintDataSources(t *testing.T) {
	var out bytes.Buffer
	printDataSources(&out, []string{"AMASS_SECRET_SHODAN_APIKEY=k"})

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 10 {
		t.Fatalf("only %d plugins were listed", len(lines))
	}

	var shodan, censys, bimi bool
	for _, l := range lines {
		f := strings.Fields(l)
		switch f[0] {
		case "Shodan":
			shodan = strings.Contains(l, "credentials in the environment")
		case "Censys":
			censys = strings.Contains(l, "needs username, secret")
		case "BIMI":
			bimi = len(f) == 1
		}
	}
	if !shodan || !censys || !bimi {
		t.Fatalf("shodan from the environment %v, censys needs keys %v, BIMI listed %v:\n%s", shodan, censys, bimi,
			out.String())
	}
}

// With no engine answering, listing its enumerations says so.
func TestPrintSessionsWithoutAnEngine(t *testing.T) {
	cfg := config.NewConfig()
	cfg.EngineAPI = &config.EngAPI{URL: "http://127.0.0.1:1"}
	var out bytes.Buffer
	if err := printSessions(cfg, &out); err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Errorf("printSessions = %v", err)
	}
}
