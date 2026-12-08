// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func benchedFixture() graphtest.PlannedGraph {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{}}}
	name := func(n string) {
		g.Assets[n] = graph.Asset{ID: n, Type: "FQDN", Key: n, Content: map[string]any{"name": n}}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	registered := func(domain string, content map[string]any) {
		name(domain)
		id := "dr-" + domain
		content["domain"] = domain
		g.Assets[id] = graph.Asset{ID: id, Type: "DomainRecord", Key: domain, Content: content}
		link(domain, "registration", id)
	}
	page := func(host, output string) {
		id := "svc-" + host
		g.Assets[id] = graph.Asset{ID: id, Type: "Service", Key: id, Content: map[string]any{"output": output}}
		link(host, "port", id)
	}

	registered("acme-current.example", map[string]any{"expiration_date": "2099-01-01",
		"created_date": "2010-05-01", "status": []any{"client transfer prohibited"}})
	registered("acme-expired.example", map[string]any{"expiration_date": "2020-03-01"})
	registered("acme-held.example", map[string]any{"expiration_date": "2099-01-01",
		"status": []any{"clientHold https://icann.org/epp#clientHold"}})
	registered("acme-again.example", map[string]any{"expiration_date": "2099-01-01", "created_date": "2026-06-01"})
	registered("acme-parked.example", map[string]any{"expiration_date": "2099-01-01"})
	name("www.acme-parked.example")
	page("www.acme-parked.example", "<html>This domain is for sale! Make an offer</html>")
	name("acme-unknown.example")
	return g
}

func TestBenchedDomain(t *testing.T) {
	g := benchedFixture()
	admitted := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	for domain, want := range map[string]string{
		"acme-current.example": "",
		"acme-expired.example": "expired 2020-03-01",
		"acme-held.example":    "client hold",
		"acme-again.example":   "registered again on 2026-06-01",
		"acme-parked.example":  "parking or for-sale page",
		"acme-unknown.example": "",
		"acme-missing.example": "",
	} {
		got, err := BenchedDomain(context.Background(), g, domain, admitted)
		switch {
		case err != nil:
			t.Errorf("%s: %v", domain, err)
		case want == "" && got != "":
			t.Errorf("%s: benched %q, want not benched", domain, got)
		case want != "" && !strings.Contains(got, want):
			t.Errorf("%s: benched %q, want it to say %q", domain, got, want)
		}
	}

	// a registration created later is only news for a domain already admitted
	if got, _ := BenchedDomain(context.Background(), g, "acme-again.example", time.Time{}); got != "" {
		t.Errorf("a candidate's recent registration benched it: %q", got)
	}
}

func TestHeldStatusKey(t *testing.T) {
	for in, want := range map[string]string{
		"clientHold":  "clienthold",
		"client hold": "clienthold",
		"CLIENT_HOLD": "clienthold",
		"pendingDelete https://icann.org/epp#pendingDelete": "pendingdelete",
	} {
		if got := heldStatusKey(in); got != want {
			t.Errorf("heldStatusKey(%q) = %q, want %q", in, got, want)
		}
	}
}
