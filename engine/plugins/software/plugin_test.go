// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package software

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// used returns the keys of the assets a service is linked to as the
// software it runs, sorted.
func used(t *testing.T, sess *plugintest.Session, svc *dbt.Entity) []string {
	t.Helper()
	ctx := context.Background()
	// the database answers with an error when there are none
	edges, _ := sess.DB().OutgoingEdges(ctx, svc, time.Time{}, "product_used")
	var out []string
	for _, edge := range edges {
		to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, to.Asset.Key())
	}
	slices.Sort(out)
	return out
}

// The software a service's stored headers name is stored as the products
// and releases the service uses, once within the time to live.
func TestSoftwareStoresWhatAServiceNames(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	d := &plugintest.Dispatcher{}
	serv := support.ServiceWithIdentifier("www.example.com", "tcp", 443)
	serv.Type = "web-service"
	serv.Attributes = map[string][]string{"Server": {"nginx/1.24.0"}, "X-Powered-By": {"PHP/8.2.12"}}
	e := &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d}

	p := NewSoftware().(*software)
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	want := []string{"PHP 8.2.12", "cpe:2.3:a:f5:nginx", "cpe:2.3:a:php:php", "nginx 1.24.0"}
	if got := used(t, sess, e.Entity); !slices.Equal(got, want) {
		t.Fatalf("the service uses %v, want %v", got, want)
	}
	releases := 0
	for _, ev := range d.Events() {
		if _, ok := ev.Entity.Asset.(*oamplat.ProductRelease); ok {
			releases++
		}
	}
	if releases != 2 {
		t.Errorf("%d releases were dispatched, want 2", releases)
	}

	// within the time to live the service is not read again
	before := len(d.Events())
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if len(d.Events()) != before {
		t.Errorf("a second check dispatched %d more events", len(d.Events())-before)
	}
}

// A service that names no software, and an event that is no service, store
// nothing.
func TestSoftwareStoresNothingWithoutAName(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	d := &plugintest.Dispatcher{}
	serv := support.ServiceWithIdentifier("quiet.example.com", "tcp", 443)
	serv.Type = "web-service"
	serv.Attributes = map[string][]string{"Content-Type": {"text/html"}}
	e := &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d}

	p := NewSoftware().(*software)
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if got := used(t, sess, e.Entity); len(got) != 0 || len(d.Events()) != 0 {
		t.Errorf("a quiet service uses %v, %d events", got, len(d.Events()))
	}

	rel := &et.Event{Entity: sess.Asset(t, &oamplat.ProductRelease{Name: "nginx 1.24.0"}), Session: sess, Dispatcher: d}
	if err := p.check(rel); err == nil {
		t.Error("an event that is no service was accepted")
	}
}
