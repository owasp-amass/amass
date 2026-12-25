// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/url"
)

// bannerEvent returns the event of a web service whose stored answer is
// body, in a session scoped to example.com.
func bannerEvent(t *testing.T, body string) (*plugintest.Session, *plugintest.Dispatcher, *et.Event) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	sess.Scope().AddDomain("example.com")
	serv := support.ServiceWithIdentifier("www.example.com", "tcp", 443)
	serv.Type = "web-service"
	serv.Output, serv.OutputLen = body, len(body)
	d := &plugintest.Dispatcher{}
	return sess, d, &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d}
}

func newBannerURLs() *bannerURLs {
	bu := NewBannerURLs().(*bannerURLs)
	bu.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return bu
}

// A banner's links into the scope are stored and sent on, and its in-scope
// email addresses, linked or bare, are stored as email identifiers; static
// files, links outside the scope and other domains' addresses are not.
func TestBannerURLsKeepWhatTheScopeHolds(t *testing.T) {
	sess, d, e := bannerEvent(t, `<html><a href="https://www.example.com/login?next=/">Sign in</a>
<img src="https://cdn.example.com/logo.png"> <a href="https://partner.example.org/offer">Partner</a>
<a href="mailto:Admin@Example.com">Mail us</a> or write to ops@example.com, not stranger@example.org.
<a href="//">empty</a></html>`)
	bu := newBannerURLs()
	if err := bu.check(e); err != nil {
		t.Fatal(err)
	}

	var urls, emails []string
	for _, ev := range d.Events() {
		switch a := ev.Entity.Asset.(type) {
		case *url.URL:
			urls = append(urls, a.Host+a.Path)
		case *general.Identifier:
			if a.Type == general.EmailAddress {
				emails = append(emails, a.ID)
			}
		}
	}
	slices.Sort(urls)
	slices.Sort(emails)
	if !slices.Equal(urls, []string{"www.example.com/login"}) {
		t.Errorf("URLs sent on = %v", urls)
	}
	// addresses are kept in lower case, each once
	if !slices.Equal(emails, []string{"admin@example.com", "ops@example.com"}) {
		t.Errorf("email addresses sent on = %v", emails)
	}

	// within the TTL the banner is not read again
	again := &plugintest.Dispatcher{}
	if err := bu.check(&et.Event{Entity: e.Entity, Session: sess, Dispatcher: again}); err != nil {
		t.Fatal(err)
	}
	if n := len(again.Events()); n != 0 {
		t.Errorf("the banner was read again within the TTL: %v", again.Names())
	}
}

// A service with no stored answer, or an answer that names nothing in
// scope, gives nothing.
func TestBannerURLsWithNothingToRead(t *testing.T) {
	for _, body := range []string{"", "SSH-2.0-OpenSSH_9.6", "see https://partner.example.org/ and a@example.org"} {
		_, d, e := bannerEvent(t, body)
		if err := newBannerURLs().check(e); err != nil {
			t.Fatal(err)
		}
		if n := len(d.Events()); n != 0 {
			t.Errorf("%q gave %v", body, d.Names())
		}
	}
}

// A link the page repeats is stored and sent on once. URLs whose paths
// differ only in case are different ones.
func TestBannerURLsSendsARepeatedLinkOnce(t *testing.T) {
	_, d, e := bannerEvent(t, `<a href="https://www.example.com/About">About</a> <a href="https://www.example.com/about">
about</a> <a href="https://www.example.com/About">About us</a> <a href="https://WWW.example.com/About">Again</a>`)
	if err := newBannerURLs().check(e); err != nil {
		t.Fatal(err)
	}

	names := d.Names()
	slices.Sort(names)
	if !slices.Equal(names, []string{"https://www.example.com/About", "https://www.example.com/about"}) {
		t.Errorf("URLs sent on = %v", names)
	}
}
