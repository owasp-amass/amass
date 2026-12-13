// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package burp

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
)

// saved is a target scope as Burp itself saves one with advanced scope
// control on: the layout a file must have to be loaded.
const saved = `{
    "target":{
        "scope":{
            "advanced_mode":true,
            "exclude":[],
            "include":[
                {
                    "enabled":true,
                    "file":"^/.*",
                    "host":"^www\\.owasp\\.org$",
                    "port":"^443$",
                    "protocol":"https"
                }
            ]
        }
    }
}`

func excluded(t *testing.T) engagement.Entries {
	t.Helper()
	s, err := engagement.Parse([]byte("out:\n  - dev.owasp.org\n  - \"*.lab.owasp.org\"\n  - 192.0.2.128/25\n"+
		"  - 192.0.2.7\n  - 2001:db8::7\n  - 2001:db8:1::/48\n  - AS64500\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return s.Excluded()
}

// Each host is a rule that matches it and nothing else; the out entries
// are exclude rules, but for those Burp has no rule for.
func TestBuild(t *testing.T) {
	s := Build([]string{"www.owasp.org", "owasp.org", "192.0.2.10", "2001:db8::1"}, excluded(t))
	var include, exclude []string
	for _, r := range s.Include {
		include = append(include, r.Host)
		if !r.Enabled || r.Protocol != "any" {
			t.Errorf("rule %+v", r)
		}
	}
	for _, r := range s.Exclude {
		exclude = append(exclude, r.Host)
	}
	if got := strings.Join(include, " "); got != `^www\.owasp\.org$ ^owasp\.org$ ^192\.0\.2\.10$ ^\[?2001:db8::1\]?$` {
		t.Errorf("include rules: %s", got)
	}
	if got := strings.Join(exclude, " "); got != `^dev\.owasp\.org$ ^.*\.lab\.owasp\.org$ ^192\.0\.2\.7$ `+
		`192.0.2.128/25 ^\[?2001:db8::7\]?$` || s.Unwritten != 2 {
		t.Errorf("exclude rules: %s; %d not written", got, s.Unwritten)
	}

	// a rule matches its host alone
	for host, want := range map[string]bool{"www.owasp.org": true, "wwwXowasp.org": false, "www.owasp.org.example": false,
		"a.www.owasp.org": false} {
		if regexp.MustCompile(include[0]).MatchString(host) != want {
			t.Errorf("%s against %s", host, include[0])
		}
	}
	for host, want := range map[string]bool{"x.lab.owasp.org": true, "a.b.lab.owasp.org": true, "lab.owasp.org": false,
		"xlab.owasp.org": false} {
		if regexp.MustCompile(exclude[1]).MatchString(host) != want {
			t.Errorf("%s against %s", host, exclude[1])
		}
	}
	for _, host := range []string{"2001:db8::1", "[2001:db8::1]"} {
		if !regexp.MustCompile(include[3]).MatchString(host) {
			t.Errorf("%s against %s", host, include[3])
		}
	}
}

// What is written has the layout of a scope Burp saved: the same keys at
// every level, and nothing of a project but its target scope.
func TestWrite(t *testing.T) {
	var written bytes.Buffer
	if err := Build([]string{"www.owasp.org"}, excluded(t)).Write(&written); err != nil {
		t.Fatal(err)
	}
	type file struct {
		Target struct {
			Scope struct {
				Advanced *bool            `json:"advanced_mode"`
				Exclude  []map[string]any `json:"exclude"`
				Include  []map[string]any `json:"include"`
			} `json:"scope"`
		} `json:"target"`
	}
	var ours, burps file
	for text, into := range map[string]*file{written.String(): &ours, saved: &burps} {
		dec := json.NewDecoder(strings.NewReader(text))
		dec.DisallowUnknownFields()
		if err := dec.Decode(into); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
	}
	if ours.Target.Scope.Advanced == nil || !*ours.Target.Scope.Advanced || len(ours.Target.Scope.Include) != 1 ||
		len(ours.Target.Scope.Exclude) != 5 {
		t.Fatalf("the scope written:\n%s", written.String())
	}
	// every key of a rule is one Burp writes, with a value of the same kind
	for key, value := range ours.Target.Scope.Include[0] {
		theirs, ok := burps.Target.Scope.Include[0][key]
		if _, text := value.(string); !ok || text != (key != "enabled") {
			t.Errorf("rule key %q: %v, and Burp's %v", key, value, theirs)
		}
	}
	if ours.Target.Scope.Include[0]["host"] != burps.Target.Scope.Include[0]["host"] ||
		!strings.Contains(written.String(), `"host": "^www\\.owasp\\.org$"`) {
		t.Errorf("the host rule:\n%s", written.String())
	}

	// no hosts and no scope: empty lists, not null ones
	written.Reset()
	if err := Build(nil, engagement.Entries{}).Write(&written); err != nil ||
		!strings.Contains(written.String(), `"exclude": []`) || !strings.Contains(written.String(), `"include": []`) {
		t.Errorf("an empty scope: %v\n%s", err, written.String())
	}
}
