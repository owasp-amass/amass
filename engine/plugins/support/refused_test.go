// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/asset-db/repository/clean"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// What a stranger wrote is not stored as it came: a host name is stored in
// DNS's own form, and a value that breaks the database's rules is refused
// and counted, so it shows in the session's log.
func TestHostileValuesAreRefusedAndCounted(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "Example", Confidence: 80}
	ctx := context.Background()

	for in, want := range map[string]string{"WWW.Example.COM.": "www.example.com",
		"bücher.example": "xn--bcher-kva.example"} {
		ent, err := CreateAsset(ctx, sess, &oamdns.FQDN{Name: in}, src)
		if err != nil || ent.Asset.Key() != want {
			t.Errorf("%s was stored as %v, %v; want %s", in, ent, err, want)
		}
	}

	var refused *clean.Refused
	for _, bad := range []string{"a\x00b.example.com", "a\x1b[2Jb.example.com", "a b.example.com",
		strings.Repeat("a", 300) + ".example.com"} {
		if ent, err := CreateAsset(ctx, sess, &oamdns.FQDN{Name: bad}, src); !errors.As(err, &refused) || ent != nil {
			t.Errorf("%q was stored: %v", bad, err)
		}
	}
	if _, err := CreateAsset(ctx, sess, &oamorg.Organization{ID: "1", Name: "Acme\x1b]0;x\x07"}, src); !errors.As(err, &refused) {
		t.Errorf("an organization named with an escape sequence was stored: %v", err)
	}

	var counted int
	for kind, n := range sess.Stats().WriteFailures() {
		if !strings.Contains(kind, "refused") || strings.ContainsAny(kind, "\x00\x1b") {
			t.Errorf("the failure kind is %q", kind)
		}
		counted += n
	}
	if counted != 5 {
		t.Errorf("%d refusals were counted, want 5: %v", counted, sess.Stats().WriteFailures())
	}
}

// A registration that withholds an address gives a sentence or a link in its
// place, which is no address and is not stored as one.
func TestTextThatIsNoAddressIsNoEmail(t *testing.T) {
	for in, want := range map[string]string{
		" Hostmaster@Example.COM ": "hostmaster@example.com",
		"Select Contact Domain Holder link at https://www.example.com/whois?domain=example.com": "",
		"REDACTED FOR PRIVACY": "",
		"":                     "",
	} {
		var got string
		if id := EmailIdentifier(in); id != nil {
			got = id.ID
		}
		if got != want {
			t.Errorf("EmailIdentifier(%q) = %q, want %q", in, got, want)
		}
	}

	sess := plugintest.NewSession(t)
	stored := StoreEmailsWithSource(sess, []string{"Hostmaster@Example.COM", "see https://www.example.com/contact"},
		&et.Source{Name: "Example", Confidence: 80}, "Example", "Example-Handler")
	if len(stored) != 1 || stored[0].Asset.Key() != "email:hostmaster@example.com" || len(sess.Stats().WriteFailures()) != 0 {
		t.Errorf("stored %d addresses, failures %v", len(stored), sess.Stats().WriteFailures())
	}
}

// A URL whose path holds escaped bytes that are no text is a sound URL: it
// is stored, its path as the URL has it.
func TestURLsWithEscapedBytesAreStored(t *testing.T) {
	sess := plugintest.NewSession(t)
	for raw, path := range map[string]string{
		"https://www.example.com/caf%E9/menu.pdf": "/caf%E9/menu.pdf",
		"https://www.example.com/a%00b":           "/a%00b",
		"https://www.example.com/x%1By#z%1B":      "/x%1By",
		"https://www.example.com/caf%C3%A9":       "/café",
	} {
		u := RawURLToOAM(raw)
		if u == nil || u.Path != path {
			t.Errorf("%s: path %+v, want %s", raw, u, path)
			continue
		}
		if ent, err := CreateAsset(context.Background(), sess, u, &et.Source{Name: "Example", Confidence: 80}); err != nil || ent == nil {
			t.Errorf("%s was not stored: %v", raw, err)
		}
	}
	if n := len(sess.Stats().WriteFailures()); n != 0 {
		t.Errorf("%d kinds of refusal: %v", n, sess.Stats().WriteFailures())
	}
}
