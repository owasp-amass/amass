// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wordlist

import (
	"bytes"
	"strings"
	"testing"
)

var (
	domains = []string{"acme.example", "eu.acme.example", "acme-backup.example"}
	names   = []string{"www.acme.example", "vpn.acme.example", "dev.api.acme.example", "api.acme.example.",
		"WWW.eu.acme.example", "acme.example", "*.cdn.acme.example", "42.acme.example",
		"0123456789abcdef0123.acme.example", "files.acme-backup.example", "www.other.example"}
	urls = []string{"https://www.acme.example/admin/login.php?next=/", "https://www.acme.example/admin/",
		"https://www.acme.example/api/v2/items/1234", "https://www.acme.example/users/pat.example/settings",
		"https://www.acme.example/~pat/notes", "https://www.acme.example/contact/someone@acme.example",
		"https://www.acme.example/files/3fa85f64-5717-4562-b3fc-2c963f66afa6/report%20q1.pdf",
		"https://www.acme.example/static/app.js", "not a web address"}
)

// The labels of a subject's names, under the longest of its domains it
// holds, are written the most used first; a name under none of them is
// counted, and nothing that is no word is written.
func TestLabels(t *testing.T) {
	l, err := Build(names, urls, domains, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var written bytes.Buffer
	if err := l.Write(&written); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(written.String()); strings.Join(got, " ") != "api www cdn dev files vpn" ||
		strings.Join(l.Kinds, ",") != Labels || l.Count[Labels] != 6 || l.Count[Paths] != 0 || l.Left[LeftNoDomain] != 1 {
		t.Errorf("the labels: %v, %+v", got, l)
	}
	if l.Words[0].Used != 2 || l.Words[1].Used != 2 || l.Words[2].Used != 1 {
		t.Errorf("how often each is used: %+v", l.Words)
	}
}

// The segments of the paths of a subject's web addresses are written,
// decoded, the most used first, after the labels when both are asked
// for; a segment that may name a person is left out and counted, and so
// is nothing that is no word.
func TestPaths(t *testing.T) {
	l, err := Build(names, urls, domains, Options{Include: " Paths , labels,paths"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(l.Kinds, ",") != "labels,paths" || l.Count[Labels] != 6 {
		t.Fatalf("the kinds: %v, %v", l.Kinds, l.Count)
	}
	var paths []string
	for _, w := range l.Words[l.Count[Labels]:] {
		if w.Kind != Paths {
			t.Errorf("%q is not a path's", w.Text)
		}
		paths = append(paths, w.Text)
	}
	if strings.Join(paths, "|") != "admin|api|app.js|contact|files|items|login.php|notes|settings|static|users|v2" ||
		l.Words[l.Count[Labels]].Used != 2 || l.Left[LeftPerson] != 3 {
		t.Errorf("the paths: %v, left out %v", paths, l.Left)
	}
	for _, w := range l.Words {
		if strings.Contains(w.Text, "pat") || strings.Contains(w.Text, "someone") || strings.Contains(w.Text, "1234") {
			t.Errorf("%q was written", w.Text)
		}
	}
	none, err := Build(nil, nil, nil, Options{Include: "paths"})
	var written bytes.Buffer
	if err != nil || len(none.Words) != 0 || none.Write(&written) != nil || written.Len() != 0 {
		t.Errorf("nothing held: %+v, %v", none, err)
	}
}

// A wordlist holds labels, paths or both, and nothing else.
func TestIncluded(t *testing.T) {
	for include, want := range map[string]string{"": "labels", "labels": "labels", "paths": "paths",
		"paths,labels": "labels,paths", " , ": "labels"} {
		got, err := Options{Include: include}.Included()
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("%q: %v, %v", include, got, err)
		}
	}
	for _, include := range []string{"names", "labels,parameters", "people"} {
		if _, err := (Options{Include: include}).Included(); err == nil || !strings.Contains(err.Error(), "a wordlist holds labels, paths") {
			t.Errorf("%q: %v", include, err)
		}
	}
	if _, err := Build(nil, nil, nil, Options{Include: "names"}); err == nil {
		t.Error("a wordlist of names was made")
	}
	if strings.Join(Includes(), ",") != "labels,paths" {
		t.Errorf("the kinds: %v", Includes())
	}
}
