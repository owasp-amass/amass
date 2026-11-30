// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestExposureChecks(t *testing.T) {
	c := ExposureChecksCatalog()
	byPath := map[string]ExposureCheck{}
	for _, ch := range c.Checks {
		byPath[ch.Path] = ch
	}

	for path, cases := range map[string]map[string]bool{
		"/.git/HEAD": {"ref: refs/heads/main\n": true, "0123456789abcdef0123456789abcdef01234567\n": true,
			"<html><body>Not found</body></html>": false},
		"/.env": {"APP_KEY=base64:abc\nDB_PASSWORD=x\n": true, "# settings\nexport API_URL=https://x\n": true,
			"<!DOCTYPE html><html>": false},
		"/.svn/entries": {"12\n": true, "10\r\ndir\n": true, "<html>": false},
		"/.DS_Store":    {"\x00\x00\x00\x01Bud1\x00\x00": true, "Bud1": false},
		"/server-status": {"<title>Apache Status</title><h1>Apache Server Status for www.example.com</h1>": true,
			"<html>status</html>": false},
		"/nginx_status": {"Active connections: 3 \nserver accepts handled requests\n": true, "ok": false},
		"/actuator": {`{"_links":{"self":{"href":"https://www.example.com/actuator","templated":false}}}`: true,
			`{"_links":{}}`: false},
		"/openapi.json": {`{"openapi": "3.0.1", "info": {}}`: true, `{"swagger": "2.0"}`: false},
		"/swagger.json": {`{"swagger": "2.0", "info": {}}`: true},
		"/metrics":      {"# HELP go_goroutines Number of goroutines.\n# TYPE go_goroutines gauge\n": true, "metrics": false},
		"/debug/vars":   {`{"cmdline": ["/app"], "memstats": {"Alloc": 1}}`: true, `{"cmdline": []}`: false},
	} {
		ch, ok := byPath[path]
		if !ok {
			t.Errorf("no check for %s", path)
			continue
		}
		for body, want := range cases {
			if got := ch.Matches([]byte(body)); got != want {
				t.Errorf("%s matches %q = %v, want %v", path, body, got, want)
			}
		}
	}
	if c.Title("git_repository") != "Git repository" || len(c.Kinds()) >= len(c.Checks) {
		t.Errorf("titles or kinds: %q, %v", c.Title("git_repository"), c.Kinds())
	}
}
