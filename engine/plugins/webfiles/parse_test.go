// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"bytes"
	"compress/gzip"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
)

func TestParseRobots(t *testing.T) {
	f := parseRobots("User-agent: *\nDisallow: /admin/ # staff\nDisallow: /\nDisallow:\n"+
		"disallow: /search*q=\nDisallow: /admin/\nDisallow: /*.pdf$\n"+
		"Sitemap: https://www.example.com/sitemap_index.xml\nsitemap: /relative.xml\n", 10, 10)
	if !slices.Equal(f.disallowed, []string{"/admin/", "/search"}) {
		t.Errorf("disallowed = %v", f.disallowed)
	}
	if !slices.Equal(f.sitemaps, []string{"https://www.example.com/sitemap_index.xml"}) {
		t.Errorf("sitemaps = %v", f.sitemaps)
	}
	if f := parseRobots("Disallow: /a\nDisallow: /b\n", 1, 1); len(f.disallowed) != 1 {
		t.Errorf("the disallowed cap was not kept: %v", f.disallowed)
	}
}

func TestParseSitemap(t *testing.T) {
	index := `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://www.example.com/pages.xml</loc></sitemap>
  <sitemap><loc>ftp://www.example.com/old.xml</loc></sitemap>
</sitemapindex>`
	if f := parseSitemap([]byte(index), 1<<20); !slices.Equal(f.sitemaps, []string{"https://www.example.com/pages.xml"}) ||
		len(f.pages) != 0 {
		t.Errorf("index = %+v", f)
	}

	set := `<?xml version="1.0" encoding="ISO-8859-1"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc> https://www.example.com/a </loc></url>
  <url><loc>https://shop.example.com/b</loc></url>
  <url><loc>https://www.example.com/a</loc></url>
</urlset>`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(set))
	_ = zw.Close()
	want := []string{"https://www.example.com/a", "https://shop.example.com/b"}
	for name, body := range map[string][]byte{"xml": []byte(set), "gzip": gz.Bytes()} {
		if f := parseSitemap(body, 1<<20); !slices.Equal(f.pages, want) {
			t.Errorf("%s pages = %v", name, f.pages)
		}
	}
	if f := parseSitemap(gz.Bytes(), 10); len(f.pages) != 0 {
		t.Errorf("a sitemap over the size cap was read: %v", f.pages)
	}

	text := "https://www.example.com/x\r\nnot a url\nhttps://www.example.com/y\n"
	if f := parseSitemap([]byte(text), 1<<20); !slices.Equal(f.pages,
		[]string{"https://www.example.com/x", "https://www.example.com/y"}) {
		t.Errorf("text pages = %v", f.pages)
	}
}

func TestParseAssetLinks(t *testing.T) {
	cert := "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	body := `[{"relation":["delegate_permission/common.handle_all_urls"],
	  "target":{"namespace":"android_app","package_name":"com.example.app",
	  "sha256_cert_fingerprints":["` + cert + `","not-a-cert"]}},
	 {"relation":["delegate_permission/common.get_login_creds"],
	  "target":{"namespace":"web","site":"https://www.example.net"}},
	 {"relation":["delegate_permission/common.get_login_creds"],
	  "target":{"namespace":"web","site":"https://login.example.org:8443"}},
	 {"relation":["delegate_permission/common.handle_all_urls"],
	  "target":{"namespace":"web","site":"https://links.example.org"}},
	 {"relation":["delegate_permission/common.get_login_creds"],
	  "target":{"namespace":"web","site":"https://192.0.2.10"}},
	 {"target":{"namespace":"android_app","package_name":"not a package"}}]`
	got := parseAssetLinks([]byte(body), 10)
	want := []fingerprint.Fingerprint{{Name: fingerprint.AndroidApp, Value: "com.example.app"},
		{Name: fingerprint.AndroidCert, Value: cert}}
	if !slices.Equal(got.fps, want) {
		t.Errorf("assetlinks = %v", got.fps)
	}
	if !slices.Equal(got.sites, []string{"www.example.net", "login.example.org"}) {
		t.Errorf("sign-in sites = %v", got.sites)
	}
	if got := parseAssetLinks([]byte(body), 1); len(got.sites) != 1 {
		t.Errorf("sign-in sites over the cap = %v", got.sites)
	}
	if got := parseAssetLinks([]byte("{}"), 10); len(got.fps)+len(got.sites) != 0 {
		t.Errorf("an object gave %v", got)
	}
}

func TestParseAppleAssociation(t *testing.T) {
	body := `{"applinks":{"apps":[],"details":[{"appID":"ABCDE12345.com.example.app","paths":["*"]},
	  {"appIDs":["ABCDE12345.com.example.app","FGHIJ67890.com.example.clip"]}]},
	  "webcredentials":{"apps":["ABCDE12345.com.example.app","bad"]}}`
	got := parseAppleAssociation([]byte(body), 1)
	want := []fingerprint.Fingerprint{{Name: fingerprint.AppleApp, Value: "ABCDE12345.com.example.app"},
		{Name: fingerprint.AppleTeam, Value: "ABCDE12345"}}
	if !slices.Equal(got.fps, want) {
		t.Errorf("apple-app-site-association (one app) = %v", got.fps)
	}
	if got := parseAppleAssociation([]byte(body), 10); len(got.fps) != 4 {
		t.Errorf("apple-app-site-association = %v", got.fps)
	}
}

func TestParseCrossDomain(t *testing.T) {
	flash := `<?xml version="1.0"?>
<cross-domain-policy>
  <allow-access-from domain="*.example.com"/>
  <allow-access-from domain="*"/>
  <allow-access-from domain="media.example.net" to-ports="443"/>
  <allow-http-request-headers-from domain="api.example.org" headers="*"/>
  <allow-access-from domain="192.0.2.10"/>
</cross-domain-policy>`
	if got := parseCrossDomain([]byte(flash), 10); !slices.Equal(got,
		[]string{"example.com", "media.example.net", "api.example.org"}) {
		t.Errorf("crossdomain.xml = %v", got)
	}

	silverlight := `<?xml version="1.0" encoding="utf-8"?>
<access-policy><cross-domain-access><policy>
  <allow-from http-request-headers="*">
    <domain uri="https://portal.example.com:8443"/>
    <domain uri="http://*.example.edu"/>
    <domain uri="*"/>
  </allow-from>
</policy></cross-domain-access></access-policy>`
	if got := parseCrossDomain([]byte(silverlight), 10); !slices.Equal(got,
		[]string{"portal.example.com", "example.edu"}) {
		t.Errorf("clientaccesspolicy.xml = %v", got)
	}
	if got := parseCrossDomain([]byte(flash), 1); len(got) != 1 {
		t.Errorf("the domain cap was not kept: %v", got)
	}
}
