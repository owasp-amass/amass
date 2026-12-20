// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/vuln"
)

// A fingerprint that names another product to store what it matches as
// names one the vulnerability catalog gives a CPE name, and never its own.
func TestStoredAsNamesACatalogProduct(t *testing.T) {
	cat, err := vuln.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	marked := 0
	for _, f := range loadProductFingerprints().Fingerprints {
		if f.StoredAs == "" {
			continue
		}
		marked++
		if strings.EqualFold(f.StoredAs, f.Product) {
			t.Errorf("%s is said to be stored as itself", f.Product)
		}
		if cpe, ok := cat.CPEName(f.StoredAs); !ok {
			t.Errorf("%s is stored as %q, which vulnerabilities.json gives no CPE name (%q)", f.Product, f.StoredAs, cpe)
		}
		// what is identified stays without a name of its own, so that it is
		// stored once, as the larger product
		if cpe, ok := cat.CPEName(f.Product); ok {
			t.Errorf("%s is stored as %q and has the CPE name %q of its own", f.Product, f.StoredAs, cpe)
		}
	}
	if marked == 0 {
		t.Error("no fingerprint names a product to be stored as")
	}
}

// identified returns the one product a web service's stored page and
// headers name.
func identified(t *testing.T, title string, headers map[string][]string) IdentifiedProduct {
	t.Helper()
	output := ""
	if title != "" {
		output = "<html><head><title>" + title + "</title></head></html>"
	}
	found := ServiceProducts("web-service", output, headers)
	if len(found) != 1 {
		t.Fatalf("%q %v names %+v, want one product", title, headers, found)
	}
	return found[0]
}

// What is part of a larger product is identified as itself and stored as
// the larger product, under that product's CPE name and without a version.
func TestProductsStoredAsTheLargerProduct(t *testing.T) {
	for _, c := range []struct {
		title, product, stored, cpe string
	}{
		{"GlobalProtect Portal", "GlobalProtect", "PAN-OS", "cpe:2.3:o:paloaltonetworks:pan-os"},
		{"Outlook Web App", "Outlook on the web", "Microsoft Exchange Server", "cpe:2.3:a:microsoft:exchange_server"},
		{"RabbitMQ Management", "RabbitMQ management UI", "RabbitMQ", "cpe:2.3:a:vmware:rabbitmq"},
		{"FortiGate", "FortiGate", "FortiOS", "cpe:2.3:o:fortinet:fortios"},
		// one name, several products: the title says which
		{"Login - Nagios XI", "Nagios", "Nagios XI", "cpe:2.3:a:nagios:nagios_xi"},
		{"Nagios Core", "Nagios", "Nagios Core", "cpe:2.3:a:nagios:nagios"},
		{"Home - Plesk Obsidian", "Plesk", "Plesk Obsidian", "cpe:2.3:a:plesk:obsidian"},
		{"UniFi Network", "UniFi", "UniFi Network Application", "cpe:2.3:a:ui:unifi_network_application"},
		// and when it does not, nothing is stored
		{"Nagios", "Nagios", "", ""},
		{"Plesk", "Plesk", "", ""},
		{"UniFi OS", "UniFi", "", ""},
		{"SonicWall - Authentication", "SonicWall", "", ""},
		// a title that names two is not taken for either
		{"Moving from Nagios Core to Nagios XI", "Nagios", "", ""},
	} {
		p := identified(t, c.title, nil)
		stored, version := p.Stored()
		cpe, ok := p.CPEName()
		if p.Product != c.product || version != "" || ok != (c.cpe != "") || cpe != c.cpe {
			t.Errorf("%q: %+v, stored as %q %q under %q", c.title, p, stored, version, cpe)
		}
		if c.stored != "" && stored != c.stored {
			t.Errorf("%q is stored as %q, want %q", c.title, stored, c.stored)
		}
		if c.stored == "" && p.StoredAs != "" {
			t.Errorf("%q is stored as %q, want nothing stored", c.title, p.StoredAs)
		}
	}
}

// ASP.NET is stored as the .NET Framework only on a header or a cookie of
// its own: the X-Powered-By header is the web server's default, whatever
// the site runs. The runtime's version is no .NET Framework release, and
// is not stored as one.
func TestASPNETIsStoredOnlyOnItsOwnWord(t *testing.T) {
	const framework = "cpe:2.3:a:microsoft:.net_framework"
	for name, c := range map[string]struct {
		headers map[string][]string
		version string
		stored  bool
	}{
		"the server's default header": {map[string][]string{"X-Powered-By": {"ASP.NET"}}, "", false},
		"its version header": {map[string][]string{"X-Powered-By": {"ASP.NET"},
			"X-AspNet-Version": {"4.0.30319"}}, "4.0.30319", true},
		"the version header alone": {map[string][]string{"X-AspNet-Version": {"4.0.30319"}}, "4.0.30319", true},
		"its session cookie": {map[string][]string{"X-Powered-By": {"ASP.NET"},
			"Set-Cookie": {"ASP.NET_SessionId=abc; path=/; HttpOnly"}}, "", true},
		"the session cookie alone": {map[string][]string{"Set-Cookie": {"ASP.NET_SessionId=abc; path=/"}}, "", true},
	} {
		p := identified(t, "", c.headers)
		stored, version := p.Stored()
		cpe, ok := p.CPEName()
		switch {
		case p.Product != "ASP.NET" || p.Version != c.version:
			t.Errorf("%s: identified %+v", name, p)
		case c.stored && (stored != ".NET Framework" || version != "" || !ok || cpe != framework):
			t.Errorf("%s: stored as %q %q under %q", name, stored, version, cpe)
		case !c.stored && (stored != "ASP.NET" || ok):
			t.Errorf("%s: stored as %q under %q, want nothing stored", name, stored, cpe)
		}
	}
}

// A BIG-IP that sets its persistence cookie is stored as the Local Traffic
// Manager, with its management page's title or without; the title alone
// names no module.
func TestBIGIPIsStoredByItsCookie(t *testing.T) {
	cookie := map[string][]string{"Set-Cookie": {"BIGipServerweb=1.2.0000"}}
	for _, c := range []struct {
		title   string
		headers map[string][]string
		stored  bool
	}{{"", cookie, true}, {"BIG-IP Configuration Utility", cookie, true}, {"BIG-IP Configuration Utility", nil, false}} {
		p := identified(t, c.title, c.headers)
		stored, _ := p.Stored()
		if _, ok := p.CPEName(); ok != c.stored || (c.stored && stored != "BIG-IP Local Traffic Manager") {
			t.Errorf("%q %v: stored as %q, %v", c.title, c.headers, stored, ok)
		}
	}
}

// The larger product stored for what a service's own headers name is the
// same software, counted once.
func TestServiceRunsCountsTheLargerProductOnce(t *testing.T) {
	s := ExposedService{
		Identified: []IdentifiedProduct{{Product: "ASP.NET", Version: "4.0.30319", StoredAs: ".NET Framework"},
			{Product: "Microsoft IIS", Version: "10.0"}},
		Products: []string{".NET Framework", "Microsoft IIS", "Microsoft IIS 10.0", "PAN-OS"},
	}
	if got, want := s.Runs(), []string{"ASP.NET 4.0.30319", "Microsoft IIS 10.0", "PAN-OS"}; !slices.Equal(got, want) {
		t.Errorf("runs %v, want %v", got, want)
	}
}
