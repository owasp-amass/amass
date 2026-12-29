// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/owasp-amass/asset-db/repository/clean"
)

// The answer read here says how a domain's users sign in. Whatever it
// holds, a brand and a sign-in host are kept only with a namespace that is
// known, and the sign-in host is a host name. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseRealm(f *testing.F) {
	f.Add("<RealmInfo Success=\"true\"><NameSpaceType>Federated</NameSpaceType>" +
		"<FederationBrandName>Example &amp; Co</FederationBrandName>" +
		"<AuthURL>https://sso.example.com/adfs/ls/?client-request-id=1</AuthURL></RealmInfo>")
	f.Add("<RealmInfo><NameSpaceType> Managed </NameSpaceType><FederationBrandName>Example</FederationBrandName></RealmInfo>")
	f.Add("<RealmInfo><NameSpaceType>Unknown</NameSpaceType><AuthURL>https://sso.example.com/</AuthURL></RealmInfo>")
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>javascript:alert(1)</AuthURL>")
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>https://user:pass@localhost:8443/</AuthURL>")
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>https://sso.example.com./&#x0a;path</AuthURL>")
	// found by fuzzing: hosts that are no names
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>https://000..</AuthURL>")
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>https://198.51.100.7/adfs</AuthURL>")
	f.Add("<NameSpaceType>Federated</NameSpaceType><AuthURL>https://sso..example.com/</AuthURL>")
	f.Add("")

	f.Fuzz(func(t *testing.T, body string) {
		r := parseRealm(body)
		if r.namespace == "" && (r.brand != "" || r.authHost != "") {
			t.Fatalf("a realm of no known namespace: %+v", r)
		}
		if r.namespace != "" && r.namespace != "managed" && r.namespace != "federated" {
			t.Fatalf("the namespace %q", r.namespace)
		}
		if h := r.authHost; h != "" {
			if _, err := netip.ParseAddr(h); err == nil || !strings.Contains(h, ".") || clean.HostName(h) != "" {
				t.Fatalf("the sign-in host %q is no host name to store", h)
			}
		}
	})
}
