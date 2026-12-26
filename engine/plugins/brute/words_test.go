// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package brute

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// forced is a session with brute forcing on, whose DNS holds the records.
func forced(t *testing.T, records ...string) (*plugintest.Session, *words, func(name string, exists bool) *plugintest.Dispatcher) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	cfg := sess.Config()
	cfg.BruteForcing, cfg.Recursive, cfg.MinForRecursive = true, true, 1
	cfg.Wordlist = []string{"www", "Dev", "vpn?d", "not a label", "dev"}
	sess.DNS(t).Add(t, records...)
	w := NewFQDNBruteForcing().(*words)

	return sess, w, func(name string, exists bool) *plugintest.Dispatcher {
		t.Helper()
		disp := &plugintest.Dispatcher{}
		e := &et.Event{Name: name, Entity: sess.Asset(t, &oamdns.FQDN{Name: name}), Session: sess, Dispatcher: disp}
		if exists {
			support.AddDNSRecordType(e, int(dns.TypeA))
		}
		if err := w.check(e); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(10 * time.Second); sess.Stats().Background() > 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the words were not all tried in 10 seconds")
			}
		}
		return disp
	}
}

// Each word is tried once below the domain, and only the names that exist
// are stored and sent on. Within the time to live the domain is not tried
// again.
func TestWordsAreTriedBelowTheDomain(t *testing.T) {
	sess, w, find := forced(t, "www.example.com. 300 IN A 192.0.2.10", "vpn7.example.com. 300 IN A 192.0.2.11")
	var buf bytes.Buffer
	w.log = slog.New(slog.NewTextHandler(&buf, nil))

	if got := find("example.com", true).Names(); !slices.Equal(got, []string{"vpn7.example.com", "www.example.com"}) {
		t.Errorf("sent on %v, want the two names that exist", got)
	}
	if done := sess.Stats().BackgroundDone(); done != 1 {
		t.Errorf("%d work items were counted, want 1", done)
	}
	asked := len(sess.DNS(t).Queries())
	again := NewFQDNBruteForcing().(*words) // as the next run starts
	e := &et.Event{Entity: sess.Asset(t, &oamdns.FQDN{Name: "example.com"}), Session: sess,
		Dispatcher: &plugintest.Dispatcher{}}
	if err := again.check(e); err != nil || sess.Stats().Background() != 0 || len(sess.DNS(t).Queries()) != asked {
		t.Errorf("the domain was tried again within its time to live (%v)", err)
	}

	w.summary.FlushAll()
	if out := buf.String(); !strings.Contains(out, "domains=1 guesses=12 resolved=2") {
		t.Errorf("summary: %s", out)
	}
}

// The words are tried below a subdomain once enough names that exist were
// found there, and as deep as the settings say.
func TestWordsAreTriedBelowSubdomains(t *testing.T) {
	for _, tt := range []struct {
		what   string
		set    func(*config.Config)
		names  []string
		exists bool
		want   string
	}{
		{"one name", func(*config.Config) {}, []string{"a.lab.example.com"}, true, "lab.example.com"},
		{"every level", func(*config.Config) {}, []string{"a.b.lab.example.com"}, true, "b.lab.example.com lab.example.com"},
		{"not enough names", func(c *config.Config) { c.MinForRecursive = 2 }, []string{"a.lab.example.com"}, true, ""},
		{"enough names", func(c *config.Config) { c.MinForRecursive = 2 },
			[]string{"a.lab.example.com", "b.lab.example.com"}, true, "lab.example.com"},
		{"too deep", func(c *config.Config) { c.MaxDepth = 2 }, []string{"a.b.lab.example.com"}, true, "lab.example.com"},
		{"not recursive", func(c *config.Config) { c.Recursive = false }, []string{"a.lab.example.com"}, true, ""},
		{"a name DNS does not have", func(*config.Config) {}, []string{"a.lab.example.com"}, false, ""},
		{"a service record", func(*config.Config) {}, []string{"_sip._tcp.example.com"}, true, ""},
		{"a host", func(*config.Config) {}, []string{"www.example.com"}, true, ""},
		{"out of scope", func(*config.Config) {}, []string{"a.lab.example.net"}, true, ""},
		{"off", func(c *config.Config) { c.BruteForcing = false }, []string{"example.com", "a.lab.example.com"}, true, ""},
	} {
		t.Run(tt.what, func(t *testing.T) {
			sess, _, find := forced(t)
			tt.set(sess.Config())
			for _, name := range tt.names {
				find(name, tt.exists)
			}
			var bases []string
			for _, q := range sess.DNS(t).Queries() {
				if base, ok := strings.CutPrefix(strings.TrimPrefix(q, "A "), "www."); ok {
					bases = append(bases, strings.TrimSuffix(base, "."))
				}
			}
			slices.Sort(bases)
			if got := strings.Join(slices.Compact(bases), " "); got != tt.want {
				t.Errorf("tried below %q, want %q; queries: %v", got, tt.want, sess.DNS(t).Queries())
			}
		})
	}
}

// Under a wildcard every guess gets an answer, and none is stored.
func TestWordsLeaveOutWildcardAnswers(t *testing.T) {
	_, _, find := forced(t, "*.example.com. 300 IN A 192.0.2.99")
	if got := find("example.com", true).Names(); len(got) != 0 {
		t.Errorf("guesses that only a wildcard answered for were sent on: %v", got)
	}
}

// Without a list of its own, a session uses the one that comes with Amass.
func TestTheShippedWordsAreTheDefault(t *testing.T) {
	c := config.NewConfig()
	if n := len(c.BruteWords()); n < 1500 {
		t.Errorf("%d words to brute force with", n)
	}
	if n := len(c.AlterationWords()); n < 200 {
		t.Errorf("%d words for alterations", n)
	}
	c.Wordlist = []string{"db?d", "DB1"}
	if got := c.BruteWords(); len(got) != 10 {
		t.Errorf("the mask gave %v", got)
	}
}
