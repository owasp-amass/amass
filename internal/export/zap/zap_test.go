// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package zap

import (
	"bytes"
	"encoding/xml"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
)

func excluded(t *testing.T) engagement.Entries {
	t.Helper()
	s, err := engagement.Parse([]byte("out:\n  - dev.owasp.org\n  - \"*.lab.owasp.org\"\n  - 192.0.2.128/25\n"+
		"  - 192.0.2.7\n  - 2001:db8::7\n  - AS64500\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return s.Excluded()
}

// whole matches as ZAP does: the expression against the whole URL,
// without regard to case.
func whole(expr, url string) bool {
	return regexp.MustCompile(`(?i)^(?:` + expr + `)$`).MatchString(url)
}

// Each host is an expression that matches every URL of that host and of
// no other; the out entries are excluded, but for those no expression
// says.
func TestBuild(t *testing.T) {
	c := Build("OWASP Amass, owasp.org", "", []string{"www.owasp.org", "192.0.2.10", "2001:db8::1"}, excluded(t))
	in, out := c.Includes(), c.Excludes()
	if len(in) != 3 || len(out) != 4 || c.Unwritten != 2 {
		t.Fatalf("included %v, excluded %v, %d not written", in, out, c.Unwritten)
	}
	for url, want := range map[string]bool{
		"https://www.owasp.org":                       true,
		"http://www.owasp.org/":                       true,
		"https://WWW.owasp.org:8443/a?b=c":            true,
		"https://www.owasp.org?x=1":                   true,
		"https://www.owasp.org#top":                   true,
		"https://www.owasp.org.example/":              false,
		"https://wwwXowasp.org/":                      false,
		"https://a.www.owasp.org/":                    false,
		"https://www.owasp.org@utica.edu/":            false,
		"https://utica.edu/www.owasp.org":             false,
		"https://utica.edu/?u=https://www.owasp.org/": false,
		"ftp://www.owasp.org/":                        false,
	} {
		if whole(in[0], url) != want {
			t.Errorf("%s against %s", url, in[0])
		}
	}
	if !whole(in[1], "http://192.0.2.10:8080/admin") || whole(in[1], "http://192.0.2.100/") ||
		!whole(in[2], "https://[2001:db8::1]:8443/") || whole(in[2], "https://[2001:db8::10]/") {
		t.Errorf("addresses: %v", in[1:])
	}
	for url, want := range map[string]bool{
		"https://x.lab.owasp.org/":            true,
		"https://a.b.lab.owasp.org:8443/x":    true,
		"https://lab.owasp.org/":              false,
		"https://xlab.owasp.org/":             false,
		"https://utica.edu/x.lab.owasp.org/":  false,
		"https://utica.edu/?h=.lab.owasp.org": false,
	} {
		if whole(out[1], url) != want {
			t.Errorf("%s against %s", url, out[1])
		}
	}
	if !whole(out[0], "https://dev.owasp.org/") || !whole(out[2], "http://192.0.2.7/") ||
		!whole(out[3], "http://[2001:db8::7]/") {
		t.Errorf("excluded: %v", out)
	}
}

// What is written reads back as a context ZAP imports: its name, that it
// is in scope, its expressions with their characters kept, the top-level
// technologies and the standard parsers.
func TestWrite(t *testing.T) {
	c := Build("OWASP Amass, owasp.org", "a <note> & more", []string{"www.owasp.org"}, excluded(t))
	var written bytes.Buffer
	if err := c.Write(&written); err != nil {
		t.Fatal(err)
	}
	text := written.String()
	if !strings.HasPrefix(text, `<?xml version="1.0" encoding="UTF-8" standalone="no"?>`+"\n<configuration>\n    <context>\n") ||
		!strings.Contains(text, "<inscope>true</inscope>") || !strings.Contains(text, "<include>WS</include>") ||
		!strings.Contains(text, "<desc>a &lt;note&gt; &amp; more</desc>") {
		t.Errorf("the file:\n%s", text)
	}
	var doc configuration
	if err := xml.Unmarshal(written.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Context
	if got.Name != "OWASP Amass, owasp.org" || !got.InScope || len(got.Include) != 1 || got.Include[0] != c.Includes()[0] ||
		len(got.Exclude) != 4 || len(got.Tech) != 5 || got.URLParser.Class != parser ||
		got.PostParser.Config != `{"kvps":"&","kvs":"=","struct":[]}` {
		t.Errorf("read back: %+v", got)
	}
	if path := os.Getenv("AMASS_ZAP_SAMPLE"); path != "" {
		if err := os.WriteFile(path, written.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
