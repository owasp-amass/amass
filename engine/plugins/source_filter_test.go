// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/dispatcher"
	"github.com/owasp-amass/amass/v5/engine/plugins/api"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/registry"
	"github.com/owasp-amass/amass/v5/engine/sessions"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// An enumeration limited to one source of names asks that source about the
// domain, and not the others: the source waits for a mark that another plugin
// sets, which the limit must not keep from running.
func TestIncludedSourceIsAsked(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := registry.NewRegistry(log)
	for _, p := range []et.Plugin{NewKnownFQDN(), api.NewHackerTarget(), api.NewAnubis()} {
		if err := p.Start(reg); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.NewConfig()
	cfg.Dir = t.TempDir()
	cfg.AddDomains("example.com")
	cfg.Transformations = map[string]*config.Transformation{"fqdn->all": {From: "fqdn", To: "all"}}
	cfg.SourceFilter.Include = []string{"HackerTarget"}
	mgr := sessions.NewManager(log, reg)
	dis := dispatcher.NewDispatcher(log, reg, mgr)
	sess, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plugintest.End(t, dis, sess) })
	web := plugintest.NewSession(t).Web()
	for _, c := range []*http.Client{sess.Clients().General, sess.Clients().Bulk} {
		c.Transport = web
	}
	web.Reply("GET api.hackertarget.com/hostsearch/", http.StatusOK, "www.example.com,192.0.2.1\n")

	ent, err := sess.DB().CreateAsset(t.Context(), &oamdns.FQDN{Name: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := dis.DispatchEvent(&et.Event{Name: "example.com", Entity: ent, Session: sess}); err != nil {
		t.Fatal(err)
	}

	// the domain, and the name the source gave for it
	deadline := time.Now().Add(30 * time.Second)
	for done := int64(0); done < 2; time.Sleep(50 * time.Millisecond) {
		if _, _, done, err = sess.Backlog().Counts(oam.FQDN); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d names were handled, want 2; requests: %v", done, web.Requests())
		}
	}
	if got := web.Requests(); len(got) != 1 {
		t.Errorf("requests = %v, want one to the included source", got)
	}
}
