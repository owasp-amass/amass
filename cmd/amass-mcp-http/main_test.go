// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/ai/mcp"
)

func TestTokens(t *testing.T) {
	strong := strings.Repeat("a", 32)
	other := strings.Repeat("b", 40)
	for name, c := range map[string]struct {
		token, op string
		ok        bool
	}{
		"read-only only":      {strong, "", true},
		"with operator":       {strong, other, true},
		"operator alone":      {"", other, false},
		"short token":         {strong[:31], "", false},
		"short operator":      {strong, other[:31], false},
		"operator same token": {strong, strong, false},
	} {
		getenv := func(k string) string {
			switch k {
			case "AMASS_MCP_TOKEN":
				return c.token
			case "AMASS_MCP_OPERATOR_TOKEN":
				return c.op
			}
			return ""
		}
		token, op, err := tokens(getenv, t.TempDir())
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", name, err, c.ok)
			continue
		}
		if c.ok && (token != c.token || op != c.op) {
			t.Errorf("%s: tokens = %q, %q", name, token, op)
		}
	}
}

// The directory is made whether or not it has been used before, also with a
// configuration kept elsewhere, and is where the tokens then go.
func TestPrepareDirectory(t *testing.T) {
	for _, cfgFile := range []string{"", "elsewhere.yaml"} {
		given := filepath.Join(t.TempDir(), "Application Support", "amass")
		dir, err := prepareDirectory(given, cfgFile)
		if err != nil || dir != given {
			t.Fatalf("with -config %q: %q, %v", cfgFile, dir, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "config.yaml")); (err == nil) != (cfgFile == "") {
			t.Errorf("with -config %q: the default configuration: %v", cfgFile, err)
		}
		if _, _, err := tokens(func(string) string { return "" }, dir); err != nil {
			t.Errorf("with -config %q: %v", cfgFile, err)
		}
	}
}

// A server whose environment names no token makes both, keeps them in files
// only the user can read, and has the same ones at its next start, which is
// where amass viz finds them.
func TestTokensKept(t *testing.T) {
	dir := t.TempDir()
	none := func(string) string { return "" }
	token, op, err := tokens(none, dir)
	if err != nil || len(token) < minTokenLength || len(op) < minTokenLength || token == op {
		t.Fatalf("tokens of %d and %d characters, %v", len(token), len(op), err)
	}
	if again, opAgain, err := tokens(none, dir); err != nil || again != token || opAgain != op {
		t.Errorf("the next start has other tokens (%v)", err)
	}
	for env, want := range map[string]string{mcp.TokenEnv: token, mcp.OperatorTokenEnv: op} {
		if kept, err := mcp.KeptToken(dir, env); err != nil || kept != want {
			t.Errorf("%s was not kept (%v)", env, err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("files %v, %v", files, err)
	}
	for _, f := range files {
		info, err := f.Info()
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
			t.Errorf("%s: %v, %v", f.Name(), info.Mode(), err)
		}
	}
}

// The links name the address given, or the server's own when it listens on
// this computer alone: one that others may reach is not guessed at.
func TestPublicURL(t *testing.T) {
	for _, c := range []struct{ given, addr, want string }{
		{"", mcp.LocalAddress, "http://127.0.0.1:18090"},
		{"", "[::1]:9000", "http://[::1]:9000"},
		{"https://amass.example.com", mcp.LocalAddress, "https://amass.example.com"},
		{"", "0.0.0.0:8090", ""},
		{"", ":8090", ""},
	} {
		if got := publicURL(c.given, c.addr); got != c.want {
			t.Errorf("publicURL(%q, %q) = %q, want %q", c.given, c.addr, got, c.want)
		}
	}
}
