// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dispatcher_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/dispatcher"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/registry"
	"github.com/owasp-amass/amass/v5/engine/sessions"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

type plugin struct{}

func (plugin) Name() string            { return "Test" }
func (plugin) Start(et.Registry) error { return nil }
func (plugin) Stop()                   {}

// engine is a dispatcher with a real session, whose handlers call handle for
// each FQDN and organization.
func engine(t *testing.T, handle func(sess et.Session, dis et.Dispatcher, e *et.Event)) (et.Session, et.Dispatcher) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := registry.NewRegistry(log)
	cfg := config.NewConfig()
	cfg.Dir = t.TempDir()
	cfg.Scope = &config.Scope{Domains: []string{"example.com"}}
	cfg.Resolvers = []string{"192.0.2.53"}
	cfg.Transformations = map[string]*config.Transformation{}
	for _, atype := range []oam.AssetType{oam.FQDN, oam.Organization} {
		cfg.Transformations[string(atype)+"->ALL"] = &config.Transformation{From: strings.ToLower(string(atype)),
			To: "all", Reach: config.ReachAny}
		if err := reg.RegisterHandler(&et.Handler{Plugin: plugin{}, Name: "Test-" + string(atype), Position: 20,
			MaxInstances: 4, EventType: atype, Transforms: []string{string(oam.FQDN)},
			Callback: func(e *et.Event) error { handle(e.Session, e.Dispatcher, e); return nil }}); err != nil {
			t.Fatal(err)
		}
	}

	mgr := sessions.NewManager(log, reg)
	dis := dispatcher.NewDispatcher(log, reg, mgr)
	sess, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plugintest.End(t, dis, sess) })
	return sess, dis
}

// linkAsset is the i-th asset of a chain, of alternating types.
func linkAsset(i int) oam.Asset {
	if i%2 == 0 {
		return &oamdns.FQDN{Name: fmt.Sprintf("host%d.example.com", i)}
	}
	return &oamorg.Organization{ID: fmt.Sprintf("org-%d", i), Name: fmt.Sprintf("Example %d", i)}
}

// An asset found by the handling of the one before it is handled at once,
// not at the pump's next look at every backlog, ten seconds apart: the type
// it is of had nothing queued when the counts were last read.
func TestAChainOfAssetsDoesNotWaitForTheTick(t *testing.T) {
	const depth = 8
	var once sync.Once
	finished := make(chan struct{})
	put := func(sess et.Session, dis et.Dispatcher, i int) {
		ent, err := sess.DB().CreateAsset(context.Background(), linkAsset(i))
		if err == nil {
			err = dis.DispatchEvent(&et.Event{Entity: ent, Session: sess, Meta: i})
		}
		if err != nil {
			t.Error(err)
		}
	}
	sess, dis := engine(t, func(sess et.Session, dis et.Dispatcher, e *et.Event) {
		if i, _ := e.Meta.(int); i < depth {
			put(sess, dis, i+1)
		} else {
			once.Do(func() { close(finished) })
		}
	})

	put(sess, dis, 0)
	select {
	case <-finished:
	case <-time.After(8 * time.Second):
		t.Fatalf("a chain of %d assets was not handled within 8 seconds", depth)
	}
}

// Assets put in the backlog without the dispatcher, as the scope does when
// it grows, are handled at once too.
func TestAssetsQueuedByTheScopeWakeThePump(t *testing.T) {
	const n = 12
	handled := make(chan struct{}, n)
	sess, _ := engine(t, func(et.Session, et.Dispatcher, *et.Event) { handled <- struct{}{} })

	for i := range n {
		ent, err := sess.DB().CreateAsset(context.Background(), linkAsset(2*i+1))
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Backlog().Enqueue(ent); err != nil {
			t.Fatal(err)
		}
	}

	timeout := time.After(6 * time.Second)
	for i := range n {
		select {
		case <-handled:
		case <-timeout:
			t.Fatalf("%d of %d assets were handled within 6 seconds", i, n)
		}
	}
}
