// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestFindLookalikes(t *testing.T) {
	g := graphtest.ServicesFixture()
	fqdn := func(name string) {
		g.Assets[name] = graph.Asset{ID: name, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
	}
	record := func(from, to, typ string, rr int) {
		fqdn(to)
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + to, FromID: from, ToID: to, Label: "dns_record",
			Type: typ, Content: map[string]any{"header": map[string]any{"rr_type": rr}}})
	}

	// A deletion typo on another party's name servers that receives mail.
	fqdn("owsp.org")
	record("owsp.org", "ns1.parking.example", "BasicDNSRelation", 2)
	record("owsp.org", "mx.parking.example", "PrefDNSRelation", 15)
	// Another suffix, delegated to the subject's own name servers.
	fqdn("owasp.com")
	record("owasp.com", "ns1.owasp.org", "BasicDNSRelation", 2)
	// An unrelated stored name that is no typo.
	fqdn("example.org")
	// A doubled key whose homepage carries the analytics ID and the title
	// of the subject's web service: a likely clone.
	fqdn("owaspp.org")
	record("owaspp.org", "ns1.host.example", "BasicDNSRelation", 2)
	g.Assets["url-owaspp"] = graph.Asset{ID: "url-owaspp", Type: "URL", Key: "https://owaspp.org/",
		Content: map[string]any{"url": "https://owaspp.org/"}}
	g.Links = append(g.Links, graph.Relation{ID: "url-owaspp-domain", FromID: "url-owaspp", ToID: "owaspp.org",
		Label: "domain", Type: "SimpleRelation"})
	fp := func(id, kind, value string, carriers ...string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Identifier", Key: kind + ":" + value,
			Content: map[string]any{"id_type": kind, "id": value}}
		for _, c := range carriers {
			g.Links = append(g.Links, graph.Relation{ID: c + "-fp-" + id, FromID: c, ToID: id, Label: "fingerprint",
				Type: "SimpleRelation"})
		}
	}
	fp("fp-ga", "analytics_id", "GTM-K9X2ZQ", "url-owaspp", "svc-web")
	fp("fp-title", "http_title", "OWASP Foundation", "url-owaspp", "svc-web")
	// one only the lookalike carries is not a copy
	fp("fp-own", "favicon_mmh3", "123456789", "url-owaspp")

	r, err := FindLookalikes(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Lookalikes) != 3 || r.Checked == 0 {
		t.Fatalf("lookalikes %+v (checked %d)\n%s", r.Lookalikes, r.Checked, r.Text())
	}

	clone := r.Lookalikes[0]
	if clone.Domain != "owaspp.org" || !clone.LikelyClone || clone.Owner != LookalikeOther ||
		len(clone.Copies) != 2 || clone.Copies[0] != "analytics ID GTM-K9X2ZQ" || clone.Copies[1] != "title OWASP Foundation" {
		t.Errorf("clone %+v", clone)
	}
	first, second := r.Lookalikes[1], r.Lookalikes[2]
	if first.Domain != "owsp.org" || first.Owner != LookalikeOther || !first.Mail || first.Imitates != "owasp.org" {
		t.Errorf("first %+v", first)
	}
	if second.Domain != "owasp.com" || second.Owner != LookalikeOwnDNS || second.Mail {
		t.Errorf("second %+v", second)
	}

	text := r.Text()
	for _, want := range []string{"Not tied to it (2)", "owsp.org (like owasp.org): receives mail",
		"LIKELY CLONE, its homepage shares analytics ID GTM-K9X2ZQ, title OWASP Foundation",
		"On its own name servers", "not necessarily hostile"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	if facts := strings.Join(r.Facts(), "\n"); !strings.Contains(facts, "lookalike_mail owsp.org") ||
		!strings.Contains(facts, "lookalike_clone owaspp.org") {
		t.Errorf("facts:\n%s", facts)
	}

	// admitted for the organization, owasp.com is one of its own domains,
	// not a lookalike of another of them
	admitted := WithAdmitted(context.Background(), func([]string) []string { return []string{"owasp.com"} })
	r, err = FindLookalikes(admitted, g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Domains, "owasp.com") {
		t.Fatalf("own domains %v lack the admitted owasp.com", r.Domains)
	}
	for _, l := range r.Lookalikes {
		if l.Domain == "owasp.com" || l.Domain == "owasp.org" {
			t.Errorf("own domain %s listed as a lookalike of %s", l.Domain, l.Imitates)
		}
	}
}

// Profiles under the organization's own handles that someone else holds
// are listed with the lookalikes; a lead judged its own, or a person's
// handle, is not.
func TestLookalikeHandles(t *testing.T) {
	g := graphtest.VendorFixture()
	g.EvidenceByID = map[string][]graph.Evidence{}
	lead := func(id, uid, user, seed string, props map[string]string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Account", Key: uid,
			Content: map[string]any{"unique_id": uid, "account_type": "platform_profile", "username": user}}
		props["verified"], props["seed_kind"] = "false", seed
		for name, value := range props {
			g.EvidenceByID[id] = append(g.EvidenceByID[id], graph.Evidence{ID: id + name, SubjectID: id,
				Kind: "property", Property: map[string]any{"property_name": name, "property_value": value}})
		}
		g.Links = append(g.Links, graph.Relation{ID: id + "-seed", FromID: id, ToID: "owasp.org",
			Label: "username_seed", Type: "SimpleRelation"})
	}
	lead("a-md", "mastodon.social:owasp", "owasp", "organization",
		map[string]string{"relevance": "unrelated", "relevance_by": "rule: nothing in common with the scope"})
	lead("a-tg", "telegram:owasp", "owasp", "organization",
		map[string]string{"relevance": "relevant", "relevance_by": "model test", "relevance_confidence": "70"})
	lead("a-jd", "mastodon.social:jdoe", "jdoe", "person", map[string]string{"relevance": "unrelated"})

	r, err := FindLookalikes(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Handles) != 1 || r.Handles[0].Handle != "owasp" || r.Handles[0].Platform != "Mastodon" {
		t.Fatalf("handles = %+v", r.Handles)
	}
	if text := r.Text(); !strings.Contains(text, "Profiles under its handles held by others (1)") ||
		!strings.Contains(text, "nothing in common with the scope") {
		t.Errorf("report:\n%s", text)
	}
	if facts := strings.Join(r.Facts(), "\n"); !strings.Contains(facts, "handle_held_by_other Mastodon:owasp") {
		t.Errorf("facts:\n%s", facts)
	}
}

// A lookalike that copies the subject's site but receives the DMARC
// reports of one of its domains is likely its own, not a clone.
func TestLookalikeReceivingTheReportsIsOwn(t *testing.T) {
	g := graphtest.ServicesFixture()
	g.Assets["owaspp.org"] = graph.Asset{ID: "owaspp.org", Type: "FQDN", Key: "owaspp.org",
		Content: map[string]any{"name": "owaspp.org"}}
	g.Assets["url-owaspp"] = graph.Asset{ID: "url-owaspp", Type: "URL", Key: "https://owaspp.org/",
		Content: map[string]any{"url": "https://owaspp.org/"}}
	g.Assets["fp-ga"] = graph.Asset{ID: "fp-ga", Type: "Identifier", Key: "analytics_id:GTM-K9X2ZQ",
		Content: map[string]any{"id_type": "analytics_id", "id": "GTM-K9X2ZQ"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "url-owaspp-domain", FromID: "url-owaspp", ToID: "owaspp.org", Label: "domain",
			Type: "SimpleRelation"},
		graph.Relation{ID: "url-fp", FromID: "url-owaspp", ToID: "fp-ga", Label: "fingerprint", Type: "SimpleRelation"},
		graph.Relation{ID: "svc-fp", FromID: "svc-web", ToID: "fp-ga", Label: "fingerprint", Type: "SimpleRelation"},
		graph.Relation{ID: "dmarc", FromID: "owasp.org", ToID: "owaspp.org", Label: "dmarc_reports_to",
			Type: "SimpleRelation"})

	r, err := FindLookalikes(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	var l *Lookalike
	for i := range r.Lookalikes {
		if r.Lookalikes[i].Domain == "owaspp.org" {
			l = &r.Lookalikes[i]
		}
	}
	if l == nil || l.Owner != LookalikeOwnMail || l.ReportsFrom != "owasp.org" || !l.LikelyClone {
		t.Fatalf("lookalike %+v", l)
	}
	text := r.Text()
	if strings.Contains(text, "LIKELY CLONE") || !strings.Contains(text, "Receiving its DMARC reports (likely its own) (1)") ||
		!strings.Contains(text, "receives the DMARC reports of owasp.org") {
		t.Errorf("report:\n%s", text)
	}
	if facts := strings.Join(r.Facts(), "\n"); strings.Contains(facts, "lookalike_clone owaspp.org") {
		t.Errorf("facts call it a clone:\n%s", facts)
	}
}

// A lens's own reads stop with a fifth of the time left, and never without
// a deadline.
func TestSoftStop(t *testing.T) {
	if !softStop(context.Background()).IsZero() {
		t.Error("a stop without a deadline")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	left := time.Until(softStop(ctx))
	if left < 7*time.Second || left > 8*time.Second {
		t.Errorf("stop in %v, want about 8s", left)
	}
}
