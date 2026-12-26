// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"bytes"
	"flag"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// planOf is the plan of amass enum with the arguments and the shipped
// defaults.
func planOf(t *testing.T, clArgs ...string) string {
	t.Helper()
	args := NewArgs()
	if err := NewFlagset(&args, flag.ContinueOnError).Parse(append(clArgs, "-plan")); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewConfig()
	if err := cfg.UpdateConfig(args); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printPlan(&out, cfg)
	return out.String()
}

// The plan says where a run starts, whom it asks, and whether it contacts
// the target, and shows no password.
func TestThePlanSaysWhatARunWouldDo(t *testing.T) {
	passive := planOf(t, "-d", "example.com")
	for _, want := range []string{"starts a passive enumeration. Nothing has been sent.", "Domains            example.com",
		"the default public resolvers", "Hosts              none", "only with a key"} {
		if !strings.Contains(passive, want) {
			t.Errorf("the passive plan lacks %q:\n%s", want, passive)
		}
	}
	for _, no := range []string{"guessed names", "altered forms", "transfer"} {
		if strings.Contains(passive, no) {
			t.Errorf("the passive plan says %q:\n%s", no, passive)
		}
	}

	active := planOf(t, "-d", "example.com", "-active", "-brute", "-alts", "-asn", "64496", "-cidr", "192.0.2.0/24",
		"-addr", "198.51.100.1-3", "-p", "80,443", "-bl", "payroll.example.com", "-include", "crt.sh", "-exclude", "Crawler",
		"-r", "192.0.2.53", "-active-route", "socks5h://user:hunter2@tor.example:9050",
		"-engine", "http://admin:hunter2@engine.example:4000")
	for _, want := range []string{"starts an active enumeration", "AS numbers         64496", "Networks           192.0.2.0/24",
		"Addresses          198.51.100.1, 198.51.100.2, 198.51.100.3", "Never investigates payroll.example.com",
		"Data sources       crt.sh", "Leaves out         Crawler", "through 192.0.2.53", "guessed names below each domain and each",
		"altered forms of the names found", "on 2 ports: 80, 443", "asked for a transfer of each domain's zone, and one question each",
		"socks5h://user:xxxxx@tor.example:9050", "http://admin:xxxxx@engine.example:4000"} {
		if !strings.Contains(active, want) {
			t.Errorf("the active plan lacks %q:\n%s", want, active)
		}
	}
	if strings.Contains(active, "hunter2") {
		t.Errorf("the plan shows a password:\n%s", active)
	}
	t.Log("\n" + active)
}
