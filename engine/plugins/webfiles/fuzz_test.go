// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
)

// The parsers below read files a web server sent. Each fuzz test holds its
// parser to what the plugins rely on, whatever the file holds; the seeds run
// with the other tests, and `go test -fuzz=<name>` searches on.

// distinct fails the test when a list names a value twice.
func distinct(t *testing.T, what string, list []string) {
	t.Helper()

	seen := map[string]bool{}
	for _, v := range list {
		if seen[v] {
			t.Errorf("%s: %q was kept twice", what, v)
		}
		seen[v] = true
	}
}

// aDomain fails the test when d is not a host name as the engine writes
// them: what a file names is stored as an FQDN.
func aDomain(t *testing.T, what, d string) {
	t.Helper()

	if d == "" || amassdns.HostName(d) != d {
		t.Errorf("%s: %q was kept as a domain", what, d)
	}
}

func FuzzParseRobots(f *testing.F) {
	f.Add("User-agent: *\nDisallow: /internal/\nDisallow: /tmp*\nSitemap: https://www.example.com/sitemap.xml\n")
	f.Add("sitemap:http://www.example.com/a.xml # one\r\nDISALLOW : /a b\r\ndisallow: /\r\ndisallow:\r\n")
	f.Add("Sitemap: /relative.xml\nSitemap: ftp://www.example.com/s.xml\nDisallow: no-slash\nDisallow: /$\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, body string) {
		const maxDisallowed, maxSitemaps = 8, 4

		file := parseRobots(body, maxDisallowed, maxSitemaps)
		if len(file.disallowed) > maxDisallowed || len(file.sitemaps) > maxSitemaps {
			t.Errorf("%d paths and %d sitemaps, more than the limits", len(file.disallowed), len(file.sitemaps))
		}
		for _, p := range file.disallowed {
			if !strings.HasPrefix(p, "/") || p == "/" || strings.ContainsAny(p, "*$ \t") {
				t.Errorf("%q was kept as a disallowed path", p)
			}
		}
		for _, s := range file.sitemaps {
			if urlHost(s) == "" {
				t.Errorf("%q was kept as a sitemap", s)
			}
		}
		distinct(t, "disallowed", file.disallowed)
		distinct(t, "sitemaps", file.sitemaps)
	})
}

func FuzzParseSitemap(f *testing.F) {
	zipped := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	index := `<sitemapindex><sitemap><loc>https://www.example.com/pages.xml</loc></sitemap></sitemapindex>`
	set := `<?xml version="1.0" encoding="ISO-8859-1"?><urlset><url><loc> https://www.example.com/about </loc></url>` +
		`<url><loc>mailto:someone@example.com</loc></url><url><loc>https://www.example.com/about</loc></url></urlset>`
	for _, seed := range [][]byte{
		[]byte(index), []byte(set), zipped(set), zipped(strings.Repeat("https://www.example.com/a\n", 4096)),
		[]byte("https://www.example.com/a\nhttps://www.example.com/b\nnot a url\n"),
		[]byte("<urlset><url><loc>https://www.example.com/a</loc>"), {0x1f, 0x8b, 0x08, 0x00}, {0x1f, 0x8b}, {},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		file := parseSitemap(body, 1<<16)
		for _, loc := range append(append([]string{}, file.sitemaps...), file.pages...) {
			if urlHost(loc) == "" || strings.TrimSpace(loc) != loc {
				t.Errorf("%q was kept as a sitemap entry", loc)
			}
		}
		distinct(t, "sitemaps", file.sitemaps)
		distinct(t, "pages", file.pages)
	})
}

func FuzzParseCrossDomain(f *testing.F) {
	f.Add([]byte(`<cross-domain-policy><allow-access-from domain="*.example.com"/><allow-access-from domain="*"/>` +
		`<allow-http-request-headers-from domain="api.example.net" headers="*"/></cross-domain-policy>`))
	f.Add([]byte(`<access-policy><cross-domain-access><policy><allow-from><domain uri="https://www.example.org:8443/x"/>` +
		`<domain uri="http://192.0.2.10"/></allow-from></policy></cross-domain-access></access-policy>`))
	f.Add([]byte(`<allow-access-from domain="a.example.com" DOMAIN="b.example.com"><domain uri=`))
	f.Add([]byte("<allow-access-from domain=\"a.example.com&#10;b\"/><allow-access-from domain='\"x\".example.com'/>"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		const max = 4

		domains := parseCrossDomain(body, max)
		if len(domains) > max {
			t.Errorf("%d domains, more than the limit of %d", len(domains), max)
		}
		for _, d := range domains {
			aDomain(t, "cross-domain policy", d)
		}
		distinct(t, "domains", domains)
	})
}

func FuzzParseHumans(f *testing.F) {
	f.Add("/* TEAM */\nDeveloper: Jane Q. Doe.\nContact: jane.doe@example.com\nSite: https://www.example.com\n")
	f.Add("/* THANKS */\nName: Alex Rivera\nhttp: //www.example.com\n/* SITE */\nSoftware: An Editor\n")
	f.Add("/*TEAM*/\r\n\tRole:\tJohn Smith\r\n\tRole: john smith\r\nRole: J\r\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, body string) {
		const max = 4

		file := parseHumans(body, max)
		if len(file.names) > max || len(file.contacts) > max {
			t.Errorf("%d names and %d contacts, more than the limit of %d", len(file.names), len(file.contacts), max)
		}
		for _, n := range file.names {
			if !humansName.MatchString(n) {
				t.Errorf("%q was kept as a name", n)
			}
		}
		for _, addr := range file.emails() {
			if !strings.Contains(addr, "@") {
				t.Errorf("%q was kept as an email address", addr)
			}
		}
		distinct(t, "names", file.names)
		distinct(t, "contacts", file.contacts)
	})
}

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"name":" Example App ","short_name":"Example","start_url":"/","icons":[{}],"related_applications":` +
		`[{"platform":"play","id":"com.example.app"},{"platform":"itunes","id":"com.example.other"},` +
		`{"platform":"PLAY","id":"not a package"}]}`))
	f.Add([]byte(`{"short_name":"Example"}`))
	f.Add([]byte(`{"related_applications":[{"platform":"play","id":"com.example.app"}]}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"name":1}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		const max = 2

		file, ok := parseManifest(body, max)
		if !ok && (file.name != "" || len(file.apps) > 0) {
			t.Errorf("a file that is no manifest gave %+v", file)
		}
		if len(file.apps) > max {
			t.Errorf("%d apps, more than the limit of %d", len(file.apps), max)
		}
		if strings.TrimSpace(file.name) != file.name {
			t.Errorf("the name %q was kept with its spaces", file.name)
		}
		for _, app := range file.apps {
			if !androidPackage.MatchString(app) {
				t.Errorf("%q was kept as an Android package", app)
			}
		}
		distinct(t, "apps", file.apps)
	})
}

func FuzzParseMatrix(f *testing.F) {
	f.Add([]byte(`{"m.server":"matrix.example.com:8448"}`))
	f.Add([]byte(`{"m.homeserver":{"base_url":"https://Matrix.Example.com./_matrix"}}`))
	f.Add([]byte(`{"m.server":"[2001:db8::1]:8448"}`))
	f.Add([]byte(`{"m.server":"192.0.2.10"}`))
	f.Add([]byte(`{"m.homeserver":{"base_url":"://"}}`))
	f.Add([]byte(`{"m.server":5}`))
	f.Add([]byte(`{"m.server":"matrix.example.com /x"}`))
	f.Add([]byte(`{"m.homeserver":{"base_url":"https://matrix.example.com<script>"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if host := parseMatrix(body); host != "" {
			aDomain(t, "matrix", host)
		}
	})
}

func FuzzParseNodeInfo(f *testing.F) {
	f.Add([]byte(`{"software":{"name":"Mastodon","version":"4.2.1"}}`))
	f.Add([]byte(`{"software":{"name":"example-server","version":"1.0 beta/2"}}`))
	f.Add([]byte(`{"software":{"name":"not a name"}}`))
	f.Add([]byte(`{"software":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		got := parseNodeInfo(body)
		if got == "" {
			return
		}
		name, version, _ := strings.Cut(got, "/")
		if !softwareName.MatchString(name) || len(version) > 64 || strings.ContainsAny(version, " /") {
			t.Errorf("%q was kept as software", got)
		}
	})
}

func FuzzParseAppAssociation(f *testing.F) {
	f.Add([]byte(`[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app",` +
		`"package_name":"com.example.app","sha256_cert_fingerprints":["` + strings.Repeat("AB:", 31) + `AB"]}},` +
		`{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"web",` +
		`"site":"https://login.example.com"}}]`))
	f.Add([]byte(`{"applinks":{"details":[{"appID":"ABCDE12345.com.example.app","appIDs":["ABCDE12345.com.example.two"]}]},` +
		`"webcredentials":{"apps":["ABCDE12345.com.example.app"]}}`))
	f.Add([]byte(`{"applinks":null,"appclips":{"apps":[1]}}`))
	f.Add([]byte(`[{"target":null}]`))
	f.Fuzz(func(t *testing.T, body []byte) {
		const max = 2

		for name, file := range map[string]appFile{
			"assetlinks.json":            parseAssetLinks(body, max),
			"apple-app-site-association": parseAppleAssociation(body, max),
		} {
			if len(file.sites) > max {
				t.Errorf("%s: %d sites, more than the limit of %d", name, len(file.sites), max)
			}
			for _, site := range file.sites {
				aDomain(t, name, site)
			}
			distinct(t, name, file.sites)

			seen := map[string]bool{}
			for _, fp := range file.fps {
				if fp.Name == "" || fp.Value == "" || seen[fp.Name+":"+fp.Value] {
					t.Errorf("%s: the fingerprint %+v is empty or kept twice", name, fp)
				}
				seen[fp.Name+":"+fp.Value] = true
			}
		}
	})
}
