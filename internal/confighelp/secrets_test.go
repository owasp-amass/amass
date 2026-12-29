// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package confighelp

import (
	"strings"
	"testing"
)

const withSecrets = `scope:
  domains:
    - owasp.org
datasources:
  - name: Shodan
    ttl: 1440
    creds:
      account:
        apikey: SECRET-KEY-123
        secret: top-secret
`

func TestRedactSecrets(t *testing.T) {
	out, err := RedactSecrets(withSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "SECRET-KEY-123") || strings.Contains(out, "top-secret") {
		t.Errorf("a credential survived redaction:\n%s", out)
	}
	if !strings.Contains(out, redacted) {
		t.Errorf("nothing was redacted:\n%s", out)
	}
	// Non-secret settings and the credential keys are kept.
	for _, keep := range []string{"owasp.org", "Shodan", "apikey", "account"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redaction dropped %q:\n%s", keep, out)
		}
	}
}

func TestRedactSecretsNoDatasources(t *testing.T) {
	in := "scope:\n  ports:\n    - 443\n"
	out, err := RedactSecrets(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "443") {
		t.Errorf("a config without datasources was altered:\n%s", out)
	}

	// An empty document comes back unchanged.
	if out, err := RedactSecrets(""); err != nil || out != "" {
		t.Errorf("empty content changed: %q, %v", out, err)
	}
}

func TestContainsSecrets(t *testing.T) {
	if !ContainsSecrets(withSecrets) {
		t.Error("credentials were not detected")
	}
	if ContainsSecrets("scope:\n  ports:\n    - 443\n") {
		t.Error("a config without credentials was flagged")
	}
	// A datasources entry without creds is not a secret.
	if ContainsSecrets("datasources:\n  - name: Shodan\n    ttl: 60\n") {
		t.Error("a credential-free data source was flagged")
	}
	// An empty creds block sets nothing.
	if ContainsSecrets("datasources:\n  - name: Shodan\n    creds: {}\n") {
		t.Error("an empty creds block was flagged")
	}
}

func TestProxyPasswordsAreSecrets(t *testing.T) {
	in := "options:\n  active_route: socks5h://alice:hunter2@tor:9050\n  active_udp_route: eth1\n"
	if !ContainsSecrets(in) {
		t.Error("a proxy password was not detected")
	}

	out, err := RedactSecrets(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("the proxy password survived redaction:\n%s", out)
	}
	for _, keep := range []string{"socks5h://alice:" + redacted + "@tor:9050", "eth1"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redaction dropped %q:\n%s", keep, out)
		}
	}

	// A proxy without a password, or an interface, is not a secret.
	for _, plain := range []string{"options:\n  active_route: socks5h://tor:9050\n",
		"options:\n  active_route: socks5h://alice@tor:9050\n", "options:\n  active_route: eth1\n"} {
		if ContainsSecrets(plain) {
			t.Errorf("%q was flagged", plain)
		}
	}
}

// The database's password is hidden with the rest of the file as it was
// written, and put back when the file is.
func TestURLPasswordsAreHiddenAndPutBack(t *testing.T) {
	in := "# ours\noptions:\n\n  database: \"postgres://acme:p@ss/word@db.example:5432/assetdb\" # the stack's\n" +
		"  engine: http://engine:4000\n  active_route: socks5h://alice:hunter2@tor:9050\n"
	out, err := RedactSecrets(in)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(strings.Replace(in, "p@ss/word", redacted, 1), "hunter2", redacted, 1)
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	if ContainsSecrets(out) {
		t.Error("a hidden password is taken for one")
	}

	edited := strings.Replace(out, "engine:4000", "engine:4001", 1)
	back, err := RestoreSecrets(edited, in)
	if err != nil || back != strings.Replace(in, "engine:4000", "engine:4001", 1) {
		t.Errorf("put back: %v\n%s", err, back)
	}
	// another address was not reached with that password
	for _, other := range []string{strings.Replace(out, "db.example", "evil.example", 1),
		strings.Replace(out, "database:", "engine2:", 1)} {
		if back, err := RestoreSecrets(other, in); err == nil || strings.Contains(back, "p@ss") {
			t.Errorf("the password was given to:\n%s", back)
		}
	}
}

// A password that changes is said, by its setting and without either
// password; one that is still hidden, or whose address changes with it, is
// not: the first is no change and the second shows in the difference.
func TestPasswordChanges(t *testing.T) {
	current := "options:\n  database: postgres://acme:s3cret@db.example:5432/assetdb\n  resolvers:\n" +
		"    - https://user:one@doh.example/dns-query\n"
	for name, tc := range map[string]struct {
		proposed string
		want     []string
	}{
		"nothing changes":      {current, nil},
		"another setting":      {current + "  probe_pace_ms: 900\n", nil},
		"the password":         {strings.Replace(current, "s3cret", "0ther", 1), []string{"options.database"}},
		"a password in a list": {strings.Replace(current, ":one@", ":two@", 1), []string{"options.resolvers[0]"}},
		"both passwords": {strings.Replace(strings.Replace(current, "s3cret", "0ther", 1), ":one@", ":two@", 1),
			[]string{"options.database", "options.resolvers[0]"}},
		"still hidden":          {strings.Replace(current, "s3cret", "***", 1), nil},
		"the address as well":   {strings.Replace(current, "s3cret@db.example", "0ther@db2.example", 1), nil},
		"the password removed":  {strings.Replace(current, "acme:s3cret@", "acme@", 1), nil},
		"a new address":         {current + "  proxy: socks5://u:p@proxy.example:1080\n", nil},
		"not a configuration":   {"options: [", nil},
		"a password with an at": {strings.Replace(current, "s3cret", "p@ss/w", 1), []string{"options.database"}},
	} {
		got := PasswordChanges(current, tc.proposed)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %q, want the settings %q", name, got, tc.want)
			continue
		}
		for i, line := range got {
			if !strings.Contains(line, "the password in "+tc.want[i]+" changes") {
				t.Errorf("%s: %q does not name %s", name, line, tc.want[i])
			}
			for _, secret := range []string{"s3cret", "0ther", "one", "two", "p@ss"} {
				if strings.Contains(line, secret) {
					t.Errorf("%s: the line shows a password: %q", name, line)
				}
			}
		}
	}
}
