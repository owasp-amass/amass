// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package identity

import "testing"

func TestTenantID(t *testing.T) {
	for body, want := range map[string]string{
		`{"token_endpoint":"x","issuer":"https://sts.windows.net/72F988BF-86F1-41AF-91AB-2D7CD011DB47/","x":1}`: "72f988bf-86f1-41af-91ab-2d7cd011db47",
		`{"issuer" : "https://login.microsoftonline.com/0a1b2c3d-0000-1111-2222-333344445555/v2.0"}`:            "0a1b2c3d-0000-1111-2222-333344445555",
		`{"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0"}`:                                        "",
		`{"error":"invalid_tenant"}`: "",
		`{"authorization_endpoint":"https://x/72f988bf-86f1-41af-91ab-2d7cd011db47/"}`: "",
	} {
		if got := tenantID(body); got != want {
			t.Errorf("tenantID(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestNamespaceType(t *testing.T) {
	for body, want := range map[string]string{
		`<RealmInfo Success="true"><State>4</State><NameSpaceType>Managed</NameSpaceType></RealmInfo>`:    "managed",
		`<RealmInfo><NameSpaceType> Federated </NameSpaceType><AuthURL>https://sts</AuthURL></RealmInfo>`: "federated",
		`<RealmInfo><NameSpaceType>Unknown</NameSpaceType></RealmInfo>`:                                   "",
		`<RealmInfo></RealmInfo>`: "",
	} {
		if got := namespaceType(body); got != want {
			t.Errorf("namespaceType(%s) = %q, want %q", body, got, want)
		}
	}
}

// Each data source is its own plugin, under its own name.
func TestPluginNames(t *testing.T) {
	for p, want := range map[string]string{NewIdentity().Name(): "Identity",
		NewMicrosoftIdentity().Name(): "Microsoft-Identity", NewOkta().Name(): "Okta"} {
		if p != want {
			t.Errorf("plugin named %q, want %q", p, want)
		}
	}
}
