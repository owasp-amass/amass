// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// identifiers returns the id_type -> id of the Identifiers among ents.
func identifiers(t *testing.T, ents []*dbt.Entity) map[string]string {
	t.Helper()

	got := map[string]string{}
	for _, ent := range ents {
		if ident, ok := ent.Asset.(*general.Identifier); ok {
			got[ident.Type] = ident.ID
		}
	}
	return got
}

func TestMatrixDelegation(t *testing.T) {
	sess, d, e := webEvent(t, "www.example.com")
	sess.Web().Reply("GET www.example.com/.well-known/matrix/server", http.StatusOK,
		`{"m.server": "matrix.example.com:443"}`)

	m := NewMatrix().(*matrix)
	m.log, m.catalog = quiet, semantics.WebFilesCatalog().Matrix
	if err := m.check(e); err != nil {
		t.Fatal(err)
	}

	f := hostFile(t, sess, "https://www.example.com/.well-known/matrix/server")
	var names []string
	for _, ent := range out(t, sess, f, "delegate") {
		if fq, ok := ent.Asset.(*oamdns.FQDN); ok {
			names = append(names, fq.Name)
		}
	}
	if !slices.Equal(names, []string{"matrix.example.com"}) {
		t.Errorf("delegates = %v", names)
	}
	if got := d.Names(); !slices.Equal(got, []string{"matrix.example.com"}) {
		t.Errorf("dispatched = %v", got)
	}
}

func TestNodeInfoSoftware(t *testing.T) {
	sess, _, e := webEvent(t, "www.example.com")
	web := sess.Web()
	web.Reply("GET www.example.com/.well-known/nodeinfo", http.StatusOK,
		`{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.1","href":"https://www.example.com/nodeinfo/2.1"}]}`)
	web.Reply("GET www.example.com/nodeinfo/2.1", http.StatusOK,
		`{"version":"2.1","software":{"name":"mastodon","version":"4.2.1"}}`)

	n := NewNodeInfo().(*nodeInfo)
	n.log, n.catalog = quiet, semantics.WebFilesCatalog().NodeInfo
	if err := n.check(e); err != nil {
		t.Fatal(err)
	}
	if got := identifiers(t, out(t, sess, e.Entity, "fingerprint")); got[fingerprint.NodeInfoSoftware] !=
		"mastodon/4.2.1" {
		t.Errorf("service fingerprints = %v", got)
	}
}

func TestManifest(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	sess.Scope().AddDomain("example.com")
	serv := webService("www.example.com", 443)
	serv.Output = `<html><head><link rel="manifest" href="/static/app.webmanifest"></head></html>`
	e := &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	sess.Web().Reply("GET www.example.com/static/app.webmanifest", http.StatusOK,
		`{"name":"Example Campus","related_applications":[{"platform":"play","id":"com.example.campus"}]}`)

	m := NewManifest().(*manifest)
	m.log, m.catalog = quiet, semantics.WebFilesCatalog().Manifest
	if err := m.check(e); err != nil {
		t.Fatal(err)
	}

	f := hostFile(t, sess, "https://www.example.com/static/app.webmanifest")
	if got := identifiers(t, out(t, sess, f, "fingerprint")); got[fingerprint.AndroidApp] != "com.example.campus" {
		t.Errorf("manifest fingerprints = %v", got)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), f, time.Time{}, PropManifestName)
	if len(tags) != 1 {
		t.Errorf("the manifest name was not kept: %v", tags)
	}
	// the page named the manifest, so no catalog path was tried
	for _, req := range sess.Web().Requests() {
		if req == "GET www.example.com/manifest.json" {
			t.Error("a catalog path was tried after the linked manifest answered")
		}
	}
}

func TestHumans(t *testing.T) {
	sess, _, e := webEvent(t, "www.example.com")
	sess.Web().Reply("GET www.example.com/humans.txt", http.StatusOK,
		"/* TEAM */\nDeveloper: John Smith\nContact: john.smith@example.com\n")

	h := NewHumans().(*humans)
	h.log, h.catalog = quiet, semantics.WebFilesCatalog().Humans
	if err := h.check(e); err != nil {
		t.Fatal(err)
	}

	crs := out(t, sess, hostFile(t, sess, "https://www.example.com/humans.txt"), "contact")
	if len(crs) != 1 {
		t.Fatalf("contact records = %v", crs)
	}
	if got := identifiers(t, out(t, sess, crs[0], "id")); len(got) != 1 {
		t.Errorf("the email address was not stored: %v", got)
	}
	if people := out(t, sess, crs[0], "person"); len(people) != 1 {
		t.Errorf("people = %v", people)
	}
}
