// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/ai/classify"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// transforms sets the session's transformations: Organization -> all enabled so
// the TTL guard resolves, and FQDN -> all at confidence 0 so widenScopeToDomain
// adds to scope but skips the backlog enqueue (plugintest has no backlog).
func transforms(sess *plugintest.Session) {
	sess.Config().Transformations = map[string]*config.Transformation{
		"organization->all": {From: "organization", To: "all", TTL: 1440, Confidence: 100},
		"fqdn->all":         {From: "fqdn", To: "all", TTL: 1440, Confidence: 0},
	}
}

func inScope(sess *plugintest.Session, name string) bool {
	_, conf := sess.Scope().IsAssetInScope(&oamdns.FQDN{Name: name}, 0)
	return conf > 0
}

func TestWidenScopeToDomain(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	h := NewHorizontals().(*horizPlugin)
	sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	strong := et.AdmissionEvidence{Signal: "shared-registrant-org", Strength: et.StrengthStrong}

	// supporting evidence alone does not admit a domain
	if h.widenScopeToDomain(sess.Ctx(), sess, "example.com", 80,
		et.AdmissionEvidence{Signal: "shared-favicon", Strength: et.StrengthSupporting}) {
		t.Fatal("a domain with only supporting evidence was admitted")
	}
	if !h.widenScopeToDomain(sess.Ctx(), sess, "example.com", 80, strong) {
		t.Fatal("a known, out-of-scope domain should be added to scope")
	}
	if !inScope(sess, "example.com") {
		t.Error("example.com should now be in scope")
	}
	if h.widenScopeToDomain(sess.Ctx(), sess, "example.com", 80, strong) {
		t.Error("a domain already in scope should not be reported as newly added")
	}
	if h.widenScopeToDomain(sess.Ctx(), sess, "never-stored.com", 80, strong) {
		t.Error("a domain with no stored FQDN should not be added")
	}
}

func TestExpandRelatedDomainsStrictPolicy(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().ApplyStrictPolicy()
	h := NewHorizontals().(*horizPlugin)

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	fq := sess.Asset(t, &oamdns.FQDN{Name: "acme.com"})
	_ = fq

	h.expandRelatedDomains(&et.Event{Session: sess, Entity: org}, org)
	if inScope(sess, "acme.com") {
		t.Error("a strict policy must not widen scope")
	}
}

func TestExpandRelatedDomainsWidensScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	// Attribution off: expansion still widens scope, it just does not journal,
	// which keeps the test independent of the journal path.
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.com"})
	sess.Edge(t, cr, link("organization"), org)

	for _, d := range []string{"acme.com", "acme.net"} {
		dr := sess.Asset(t, &oamreg.DomainRecord{Domain: d, Name: d, ID: "D-" + d})
		sess.Edge(t, dr, link("registrant_contact"), cr)
		sess.Asset(t, &oamdns.FQDN{Name: d})
	}
	// a certificate authority put the organization in a certificate for
	// acme.com
	certificateOf(t, sess, org, "aa10", "www.acme.com")

	h.expandRelatedDomains(&et.Event{Session: sess, Entity: org}, org)

	// Both apex domains share the registrant organization, a strong signal
	// that is the registrant's own word. An authority's certificate adds
	// acme.com to scope; acme.net, which only its registration ties to the
	// organization, waits for a second party.
	if !inScope(sess, "acme.com") {
		t.Error("acme.com should have been added to scope by the scored expansion")
	}
	if inScope(sess, "acme.net") {
		t.Error("acme.net has its registrant's word only and should wait for review")
	}

	// A privacy-proxy organization is never correlated on, so a second run for a
	// proxy org adds nothing.
	proxy := sess.Asset(t, &oamorg.Organization{ID: "org-2", Name: "Domains By Proxy, LLC"})
	pcr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/stranger.com"})
	sess.Edge(t, pcr, link("organization"), proxy)
	pdr := sess.Asset(t, &oamreg.DomainRecord{Domain: "stranger.com", Name: "stranger.com", ID: "D-stranger"})
	sess.Edge(t, pdr, link("registrant_contact"), pcr)
	sess.Asset(t, &oamdns.FQDN{Name: "stranger.com"})

	h.expandRelatedDomains(&et.Event{Session: sess, Entity: proxy}, proxy)
	if inScope(sess, "stranger.com") {
		t.Error("a privacy-proxy organization must not widen scope")
	}
}

func TestHorizontalScorerLoads(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Config().Dir = t.TempDir()
	h := NewHorizontals().(*horizPlugin)

	_, journalPath, err := sess.Config().AIAttribution(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	modelPath := ai.HorizontalKind.Path(journalPath)
	if err := os.MkdirAll(filepath.Dir(modelPath), 0o755); err != nil {
		t.Fatal(err)
	}
	model := classify.LinearModel{
		ModelID: "test-horiz", Task: ai.HorizontalTask, FeatureVersion: ai.HorizontalFeatureVersion,
		SkipThreshold: 0.7, ReviewThreshold: 0.7,
		Classes: []classify.LinearClass{
			{Label: "unrelated", Bias: 0, Weights: map[string]float64{"signal:" + lens.SigSharedNameServer: 0}},
			{Label: "potential_relation", Bias: 0, Weights: map[string]float64{"signal:" + lens.SigSharedNameServer: 5}},
		},
	}
	data, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modelPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	s := h.horizontalScorer(sess)
	if s == nil || s.ModelName() != "test-horiz" {
		t.Fatalf("horizontalScorer should load the model, got %v", s)
	}
	if h.horizontalScorer(sess) != s {
		t.Error("the scorer should be cached, not reloaded")
	}
	// a model trained before models learned to reject never rejects
	if _, ok := s.RejectsAt(0.01); ok {
		t.Error("a model without a tested reject bar rejected")
	}

	// A different session with attribution off gets no scorer.
	off := plugintest.NewSession(t)
	off.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	if NewHorizontals().(*horizPlugin).horizontalScorer(off) != nil {
		t.Error("attribution off should yield no scorer")
	}
}

func TestExpandRelatedInfrastructureWidensScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)

	// the organization is the target the run was given: every registry
	// record of its name counts as its own (speaksFor)
	sess.Scope().AddOrgByName("Acme Corporation")
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/ip/acme"})
	sess.Edge(t, cr, link("organization"), org)

	// A netblock registered to the org (strong), with its Netblock asset.
	nbCIDR := netip.MustParsePrefix("192.0.2.0/24")
	ipr := sess.Asset(t, &oamreg.IPNetRecord{CIDR: nbCIDR, Handle: "NET-192-0-2-0-1", Type: "IPv4",
		StartAddress: netip.MustParseAddr("192.0.2.0"), EndAddress: netip.MustParseAddr("192.0.2.255"), Name: "ACME"})
	sess.Edge(t, ipr, link("registrant_contact"), cr)
	sess.Asset(t, &oamnet.Netblock{CIDR: nbCIDR, Type: "IPv4"})

	// An AS registered to the org (strong) that announces one prefix: a small
	// enterprise network, so the prefix it announces is strong too.
	asr := sess.Asset(t, &oamreg.AutnumRecord{Number: 64500, Handle: "AS64500", Name: "ACME"})
	sess.Edge(t, asr, link("registrant_contact"), cr)
	as := sess.Asset(t, &oamnet.AutonomousSystem{Number: 64500})
	sess.Edge(t, as, link("registration"), asr)
	annCIDR := netip.MustParsePrefix("203.0.113.0/24")
	ann := sess.Asset(t, &oamnet.Netblock{CIDR: annCIDR, Type: "IPv4"})
	sess.Edge(t, as, link("announces"), ann)

	// A second AS registered to the org announcing many prefixes: those are
	// supporting only, review not expansion.
	bigr := sess.Asset(t, &oamreg.AutnumRecord{Number: 64501, Handle: "AS64501", Name: "ACME"})
	sess.Edge(t, bigr, link("registrant_contact"), cr)
	big := sess.Asset(t, &oamnet.AutonomousSystem{Number: 64501})
	sess.Edge(t, big, link("registration"), bigr)
	var bigCIDR netip.Prefix
	for i := 0; i < 40; i++ {
		bigCIDR = netip.MustParsePrefix(fmt.Sprintf("198.18.%d.0/24", i))
		nb := sess.Asset(t, &oamnet.Netblock{CIDR: bigCIDR, Type: "IPv4"})
		sess.Edge(t, big, link("announces"), nb)
	}

	h.expandRelatedInfrastructure(&et.Event{Session: sess, Entity: org}, org)

	if _, c := sess.Scope().IsAssetInScope(&oamnet.Netblock{CIDR: nbCIDR, Type: "IPv4"}, 0); c <= 0 {
		t.Error("the RIR-registered netblock should be added to scope")
	}
	if _, c := sess.Scope().IsAssetInScope(&oamnet.AutonomousSystem{Number: 64500}, 0); c <= 0 {
		t.Error("the RIR-registered AS should be added to scope")
	}
	// The small AS's prefix expands; a large AS's announced-only prefix is
	// supporting, so it must not auto-expand.
	if _, c := sess.Scope().IsAssetInScope(&oamnet.Netblock{CIDR: annCIDR, Type: "IPv4"}, 0); c <= 0 {
		t.Error("a netblock the organization's small AS announces should be added to scope")
	}
	if _, c := sess.Scope().IsAssetInScope(&oamnet.Netblock{CIDR: bigCIDR, Type: "IPv4"}, 0); c > 0 {
		t.Error("an announced-only netblock of a large AS must not auto-expand scope")
	}
}

// A netblock in scope already is not proposed for it, though its evidence
// alone would leave it for review: it is counted as in scope.
func TestInfrastructureInScopeIsNotLeftForReview(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	var logs lockedBuffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))
	h := NewHorizontals().(*horizPlugin)
	h.reevals = nil

	// the organization is the target the run was given: every registry
	// record of its name counts as its own (speaksFor)
	sess.Scope().AddOrgByName("Acme Corporation")
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/ip/acme"})
	sess.Edge(t, cr, link("organization"), org)

	// an AS registered to the organization that announces many prefixes:
	// each prefix has supporting evidence only
	asr := sess.Asset(t, &oamreg.AutnumRecord{Number: 64501, Handle: "AS64501", Name: "ACME"})
	sess.Edge(t, asr, link("registrant_contact"), cr)
	as := sess.Asset(t, &oamnet.AutonomousSystem{Number: 64501})
	sess.Edge(t, as, link("registration"), asr)
	for i := 0; i < 40; i++ {
		nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix(fmt.Sprintf("198.18.%d.0/24", i)), Type: "IPv4"})
		sess.Edge(t, as, link("announces"), nb)
	}
	// one of them was admitted before this run
	if added, why := h.widenScopeToAsset(sess.Ctx(), sess, "Netblock", "198.18.0.0/24", 100,
		et.AdmissionEvidence{Signal: lens.SigIPNetRegistrantOrg, Strength: et.StrengthStrong}); !added {
		t.Fatalf("198.18.0.0/24 was not admitted: %s", why)
	}

	h.expandRelatedInfrastructure(&et.Event{Session: sess, Entity: org}, org)
	out := logs.String()
	if !strings.Contains(out, "infrastructure correlation evaluated") || !strings.Contains(out, "in_scope=1") {
		t.Errorf("the netblock in scope already was not counted as in scope:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "left a candidate for review") && strings.Contains(line, "asset=198.18.0.0/24") {
			t.Errorf("the netblock in scope already was left for review: %s", line)
		}
	}
	if !strings.Contains(out, "asset=198.18.1.0/24") {
		t.Errorf("a netblock outside the scope was not left for review:\n%s", out)
	}
}

func TestJournalFor(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)

	// Default settings leave attribution enabled, so a journal is configured.
	if h.journalFor(sess) == nil {
		t.Error("journalFor should return a journal when attribution is enabled")
	}
	// With attribution off there is no journal.
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	if h.journalFor(sess) != nil {
		t.Error("journalFor should return nil when attribution is off")
	}
}

// A model's own answer on an admission it did not make becomes the pending
// expansion's advice; a rule's or a failed model's decision gives none.
func TestScopeAdvice(t *testing.T) {
	for _, tc := range []struct {
		conclusion et.AdmissionOutcome
		want       string
	}{
		{et.Rejected, review.ScopeAdviceReject},
		{et.Admitted, review.ScopeAdviceAdmit},
		{"", ""},
	} {
		a := scopeAdvice(&et.AdmissionDecision{Outcome: et.Rejected, Confidence: 93, DecidedBy: "model test",
			Rationale: "a template icon", Conclusion: tc.conclusion})
		if tc.want == "" {
			if a != nil {
				t.Errorf("no conclusion gave advice %+v", a)
			}
			continue
		}
		if a == nil || a.Decision != tc.want || a.Model != "model test" || a.Confidence != 93 ||
			a.Reason != "a template icon" {
			t.Errorf("%s: advice %+v", tc.conclusion, a)
		}
	}
}

// A candidate left for review is examined: its own name is stored when only
// names under it were, the scope marks its domain, and it is queued once for
// the handlers that ask a registry and a resolver. When the registration
// they store names the organization, and that is a second party's word
// beside what was known, the next pass admits the candidate.
func TestCandidatesLeftForReviewAreExamined(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	// a public source names a host of the candidate as the organization's
	// website: one party's word, so the candidate waits
	www := sess.Asset(t, &oamdns.FQDN{Name: "www.acme.net"})
	site := sess.Asset(t, &oamurl.URL{Raw: "https://www.acme.net/", Scheme: "https", Host: "www.acme.net", Path: "/"})
	sess.Edge(t, org, link("website"), site)
	sess.Edge(t, site, link("domain"), www)
	ev := &evaluation{said: make(map[string]string)}
	d := lens.HorizontalDomain{Domain: "acme.net", Confidence: 80, SignalIDs: []string{lens.SigOfficialWebsite}}
	h.forReview(sess, ev, nil, org, "Acme Corporation", d)

	apex := h.domainEntity(sess.Ctx(), sess, "acme.net")
	if apex == nil {
		t.Fatal("the candidate's own name was not stored")
	}
	if got := sess.Scope().Standing(apex.Asset); got != et.StandingExamined {
		t.Errorf("the candidate's standing: %s", got)
	}
	if !sess.Backlog().Has(apex) {
		t.Error("the candidate was not queued for its examination")
	}
	if inScope(sess, "acme.net") {
		t.Error("a candidate under examination is not in scope")
	}

	// the next pass leaves it for review again, and does not queue it again
	queued := len(sess.Enqueued())
	h.forReview(sess, ev, nil, org, "Acme Corporation", d)
	if got := len(sess.Enqueued()); got != queued {
		t.Errorf("%d assets queued after the second pass, want %d", got, queued)
	}

	// the registration the examination stored names the organization: the
	// candidate's own word, which a public source's does not second. A
	// certificate authority's word for the organization does.
	certificateOf(t, sess, org, "ee50", "www.acme.net")
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.net"})
	sess.Edge(t, cr, link("organization"), org)
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme.net", Name: "acme.net", ID: "D-acme.net"})
	sess.Edge(t, dr, link("registrant_contact"), cr)
	// the record comes by: the organization the candidate is examined for
	// is scored at once
	h.scoreExamined(&et.Event{Session: sess, Entity: dr})
	if !inScope(sess, "acme.net") {
		t.Error("a registration that names the organization, with an authority's word, admits the candidate")
	}

	// a record of a domain that is not being examined scores nothing
	other := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme.org", Name: "acme.org", ID: "D-acme.org"})
	sess.Edge(t, other, link("registrant_contact"), cr)
	h.scoreExamined(&et.Event{Session: sess, Entity: other})
	if inScope(sess, "acme.org") {
		t.Error("a record of a domain that is not examined was scored")
	}
}

// A candidate that is rejected is no longer examined, and one taken back
// for review is examined again.
func TestRejectedCandidatesAreNoLongerExamined(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	h := NewHorizontals().(*horizPlugin)

	ev := &evaluation{said: make(map[string]string)}
	d := lens.HorizontalDomain{Domain: "acme.net", Confidence: 50, SignalIDs: []string{"reverse-dns-own-network"}}
	h.forReview(sess, ev, nil, nil, "Acme Corporation", d)
	apex := h.domainEntity(sess.Ctx(), sess, "acme.net")
	if apex == nil || sess.Scope().Standing(apex.Asset) != et.StandingExamined {
		t.Fatal("the candidate left for review is not examined")
	}

	h.unexamine(sess, "Acme Corporation", "acme.net")
	if got := sess.Scope().Standing(apex.Asset); got == et.StandingExamined {
		t.Errorf("the rejected candidate's standing: %s", got)
	}

	queued := len(sess.Enqueued())
	h.forReview(sess, ev, nil, nil, "Acme Corporation", d)
	if got := sess.Scope().Standing(apex.Asset); got != et.StandingExamined {
		t.Errorf("the candidate taken back for review: %s", got)
	}
	if got := len(sess.Enqueued()); got != queued+1 {
		t.Errorf("%d assets queued after it was taken back, want %d", got, queued+1)
	}
}
