// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package registrant

import "testing"

func TestDetectRegistrantPlaceholder(t *testing.T) {
	cases := []struct {
		value string
		proxy bool
	}{
		{"Domains By Proxy, LLC", true},
		{"WhoisGuard, Inc.", true},
		{"Contact Privacy Inc. Customer 0123456789", true},
		{"REDACTED FOR PRIVACY", true},
		{"Perfect Privacy, LLC", true},
		{"Identity Protected", true},
		// names as Amass stores them: lower case, the legal form dropped
		{"perfect privacy", true},
		{"contact privacy", true},
		{"Private by Design, LLC", true},
		// a registrar's privacy mailbox domain, which stands in for the
		// registrant's own address
		{"MaskedDetails", true},
		{"abc123@maskeddetails.example", true},
		// a domain or mail address writes the wording without spaces
		{"dataprotected.example", true},
		{"owner@domainsbyproxy.example", true},
		{"proxymesh.example", false},
		{"acme.example", false},
		// the pair rule: two of the words such services are named with
		{"Example Privacy Protect, LLC (ExamplePrivacyProtect)", true},
		{"example privacy protect", true},
		{"Acme Proxy Guard Ltd", true},
		{"ExampleProxyGuard", false}, // the first stem must start a word
		{"WhoisShield Proxy", true},
		{"Privacyservice Example", true},
		// one such word is not enough, and neither is the same word twice
		{"Privacy International", false},
		{"ProxyMesh, Inc.", false},
		{"Proxy Proxy", false},
		{"Acme Guard Services", false},
		// a real organization the rule would match, listed as an exception
		{"California Privacy Protection Agency", false},
		{"n/a", false}, // score 4, below the placeholder threshold on its own
		{"Utica University", false},
		{"State University of New York", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsPrivacyProxyName(c.value); got != c.proxy {
			d := DetectRegistrantPlaceholder(c.value)
			t.Errorf("IsPrivacyProxyName(%q) = %v, want %v (score %d, matches %+v)",
				c.value, got, c.proxy, d.Score, d.Matches)
		}
	}
}

// A phrase of the catalog is reported under a label made from its words.
func TestDetectionNamesWhatMatched(t *testing.T) {
	d := DetectRegistrantPlaceholder("Domains By Proxy, LLC")
	if !d.IsPlaceholder || len(d.Matches) == 0 || d.Matches[0].Indicator != "DOMAINS_BY_PROXY" {
		t.Errorf("a named service: %+v", d)
	}
	d = DetectRegistrantPlaceholder("Acme Proxy Guard Ltd")
	if len(d.Matches) != 1 || d.Matches[0].Indicator != "PRIVACY_SERVICE_WORD_PAIR" || d.Matches[0].Pattern != "proxy guard" {
		t.Errorf("the pair rule: %+v", d)
	}
}
