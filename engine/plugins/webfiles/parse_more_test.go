// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"slices"
	"testing"
)

func TestManifestLink(t *testing.T) {
	for page, want := range map[string]string{
		`<head><link rel="manifest" href="/static/app.webmanifest"></head>`: "https://www.example.com/static/app.webmanifest",
		`<link href='manifest.json' rel='icon manifest'>`:                   "https://www.example.com/manifest.json",
		`<LINK REL=manifest HREF=https://www.example.com/m.json>`:           "https://www.example.com/m.json",
		`<link rel="manifest" href="https://cdn.example.net/m.json">`:       "",
		`<link rel="stylesheet" href="/site.css">`:                          "",
	} {
		if got := manifestLink("https://www.example.com", page); got != want {
			t.Errorf("manifestLink(%q) = %q, want %q", page, got, want)
		}
	}
}

func TestParseManifest(t *testing.T) {
	f, ok := parseManifest([]byte(`{"name":" Example Campus ","short_name":"Campus","start_url":"/",
	  "related_applications":[{"platform":"play","id":"edu.example.campus","url":"https://play.google.com/x"},
	  {"platform":"itunes","url":"https://apps.apple.com/app/id123"},{"platform":"play","id":"not a package"}]}`), 10)
	if !ok || f.name != "Example Campus" || !slices.Equal(f.apps, []string{"edu.example.campus"}) {
		t.Errorf("manifest = %+v, %v", f, ok)
	}
	if _, ok := parseManifest([]byte(`{"version":"1.0"}`), 10); ok {
		t.Error("a JSON object that names no app parsed as a manifest")
	}
	if f, ok := parseManifest([]byte(`{"short_name":"Campus","icons":[]}`), 10); !ok || f.name != "Campus" {
		t.Errorf("short name only = %+v, %v", f, ok)
	}
}

func TestParseMatrix(t *testing.T) {
	for body, want := range map[string]string{
		`{"m.server": "matrix.example.com:443"}`:                              "matrix.example.com",
		`{"m.server": "chat.example.org"}`:                                    "chat.example.org",
		`{"m.homeserver": {"base_url": "https://synapse.example.net:8448/"}}`: "synapse.example.net",
		`{"m.server": "192.0.2.5:8448"}`:                                      "",
		`{"m.server": "[2001:db8::1]:8448"}`:                                  "",
		`not json`:                                                            "",
	} {
		if got := parseMatrix([]byte(body)); got != want {
			t.Errorf("parseMatrix(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestNodeInfo(t *testing.T) {
	disc := `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://social.example.com/nodeinfo/2.0"},
	  {"rel":"http://nodeinfo.diaspora.software/ns/schema/2.1","href":"/nodeinfo/2.1"},
	  {"rel":"https://www.w3.org/ns/activitystreams#Application","href":"https://social.example.com/actor"}]}`
	if got := nodeInfoSchemaLink("https://social.example.com", []byte(disc)); got != "https://social.example.com/nodeinfo/2.1" {
		t.Errorf("schema link = %q", got)
	}
	away := `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://other.example.net/n"}]}`
	if got := nodeInfoSchemaLink("https://social.example.com", []byte(away)); got != "" {
		t.Errorf("a schema link on another host = %q", got)
	}

	for body, want := range map[string]string{
		`{"version":"2.1","software":{"name":"Mastodon","version":"4.2.1"},"openRegistrations":true}`: "mastodon/4.2.1",
		`{"software":{"name":"example-server"}}`:                                                      "example-server",
		`{"software":{"name":"bad name","version":"1"}}`:                                              "",
	} {
		if got := parseNodeInfo([]byte(body)); got != want {
			t.Errorf("parseNodeInfo(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestParseHumans(t *testing.T) {
	body := `/* TEAM */
	Web developer: Jane Q. Doe.
	Contact: jane [at] example.com
	Twitter: @janedoe
	Site: https://jane.example.com
	Location: Utica, NY.

	Designer: John Smith
	Contact: john.smith@example.com

	/* THANKS */
	Name: Alex Rivera

	/* SITE */
	Last update: 2026/01/01
	Standards: HTML5, CSS3
	Software: Visual Studio Code
	Contact: webmaster@example.com`
	f := parseHumans(body, 10)
	if !slices.Equal(f.names, []string{"Jane Q. Doe", "John Smith", "Alex Rivera"}) {
		t.Errorf("names = %v", f.names)
	}
	want := []string{"https://jane.example.com", "john.smith@example.com", "webmaster@example.com"}
	if !slices.Equal(f.contacts, want) {
		t.Errorf("contacts = %v", f.contacts)
	}
	if got := f.emails(); !slices.Equal(got, want[1:]) {
		t.Errorf("emails = %v", got)
	}
	if f := parseHumans(body, 1); len(f.names) != 1 {
		t.Errorf("the name cap was not kept: %v", f.names)
	}
}
