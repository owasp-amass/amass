// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// lockedBuffer is a log a test reads while a scheduled run may write to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// eventually waits for what a scheduled run brings about.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()

	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// certificateOf stores a certificate of the organization for the host, the
// way the organization certificate search does.
func certificateOf(t *testing.T, sess *plugintest.Session, org *dbt.Entity, serial, host string) {
	t.Helper()

	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://ct.example/" + serial})
	sess.Edge(t, cr, link("organization"), org)
	cert := sess.Asset(t, &oamcert.TLSCertificate{Version: "3", SerialNumber: serial, SubjectCommonName: host})
	sess.Edge(t, cert, link("subject_contact"), cr)
	sess.Edge(t, cert, link("common_name"), sess.Asset(t, &oamdns.FQDN{Name: host}))
}

// Asked for many times at once, a pass runs once, and once more when the gap
// has passed; the other pass for the same organization is paced on its own.
func TestEvaluatePacesRuns(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = 200*time.Millisecond, nil
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	run := func(*evaluation) { runs.Add(1) }
	for i := 0; i < 5; i++ {
		h.evaluate(sess, org, passDomains, run)
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("runs at once = %d, want 1", n)
	}

	eventually(t, "the run after the gap", func() bool { return runs.Load() == 2 })
	time.Sleep(300 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Fatalf("runs after the gap = %d, want 2", n)
	}

	h.evaluate(sess, org, passInfrastructure, run)
	if n := runs.Load(); n != 3 {
		t.Errorf("the other pass did not run at once: runs = %d", n)
	}
}

// A run asked for while the pass is running follows it.
func TestEvaluateAskedDuringRun(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = 30*time.Millisecond, nil
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	var run func(*evaluation)
	run = func(*evaluation) {
		if runs.Add(1) == 1 {
			h.evaluate(sess, org, passDomains, run)
			time.Sleep(80 * time.Millisecond)
		}
	}
	h.evaluate(sess, org, passDomains, run)

	eventually(t, "the run that follows", func() bool { return runs.Load() == 2 })
	time.Sleep(100 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Errorf("runs = %d, want 2", n)
	}
}

// After a run come the scheduled ones, the last wait again and again for as
// long as the session runs, and none once it has ended.
func TestEvaluateScheduledRuns(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = time.Millisecond, []time.Duration{20 * time.Millisecond, 40 * time.Millisecond}
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	h.evaluate(sess, org, passDomains, func(*evaluation) { runs.Add(1) })

	// the first run, the two scheduled ones, and the last wait twice more
	eventually(t, "the scheduled runs to repeat", func() bool { return runs.Load() >= 5 })

	sess.Kill()
	time.Sleep(100 * time.Millisecond)
	ended := runs.Load()
	time.Sleep(200 * time.Millisecond)
	if n := runs.Load(); n != ended {
		t.Errorf("%d runs after the session ended", n-ended)
	}
}

// A collector that stored something about an organization in scope has it
// scored again; an organization out of scope is left alone.
func TestEvidenceStoredScoresTheOrganization(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = time.Millisecond, nil

	o := &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"}
	org := sess.Asset(t, o)
	certificateOf(t, sess, org, "aa11", "www.acme.net")

	h.evidenceStored(sess, org)
	if inScope(sess, "acme.net") {
		t.Fatal("an organization out of scope was scored")
	}

	sess.Scope().Add(o)
	h.evidenceStored(sess, org)
	if !inScope(sess, "acme.net") {
		t.Error("the organization in scope was not scored after a collector stored a certificate of it")
	}
}

// What an examination stored about a candidate is scored when the handler
// says so, for the organization the candidate is examined for; a domain
// that is not being examined scores nothing.
func TestCandidateEvidenceScoresTheOrganization(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = time.Millisecond, nil
	remove := support.OnCandidateEvidence(h.scoreCandidate)
	defer remove()

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	certificateOf(t, sess, org, "aa12", "www.acme.net")

	support.CandidateEvidenceStored(sess, "acme.net")
	time.Sleep(50 * time.Millisecond)
	if inScope(sess, "acme.net") {
		t.Fatal("a domain that is not being examined was scored")
	}

	h.examinedFor(sess, "acme.net", org)
	support.CandidateEvidenceStored(sess, "ACME.net")
	eventually(t, "acme.net to be added to scope", func() bool { return inScope(sess, "acme.net") })
}

// A session that ended is not scored again, and is forgotten.
func TestEvaluateEndsWithSession(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = time.Millisecond, []time.Duration{30 * time.Millisecond}
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	run := func(*evaluation) { runs.Add(1) }
	h.evaluate(sess, org, passDomains, run)
	sess.Kill()

	time.Sleep(120 * time.Millisecond)
	h.evaluate(sess, org, passDomains, run)
	if n := runs.Load(); n != 1 {
		t.Errorf("runs = %d, want 1", n)
	}
	eventually(t, "the session to be forgotten", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()

		return len(h.evals) == 0
	})
}

// Evidence stored after the organization first came by is scored when the
// organization is next named: a certificate for a host of a domain not seen
// before adds that domain, whose own name is stored for it.
func TestExpandRelatedDomainsSeesLaterEvidence(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	var logs lockedBuffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))
	h := NewHorizontals().(*horizPlugin)
	// a gap that the writes between the two calls fit in on a slow machine,
	// so that the second call is inside it
	h.evalGap, h.reevals = 2*time.Second, nil

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	e := &et.Event{Session: sess, Entity: org}
	h.expandRelatedDomains(e, org)
	if out := logs.String(); !strings.Contains(out, "horizontal correlation evaluated") ||
		!strings.Contains(out, "candidates=0") {
		t.Fatalf("the first run did not say that it found nothing:\n%s", out)
	}

	certificateOf(t, sess, org, "aa11", "www.acme.net")
	h.expandRelatedDomains(e, org)
	if inScope(sess, "acme.net") {
		t.Fatal("the pass ran again within the gap")
	}
	eventually(t, "acme.net to be added to scope", func() bool { return inScope(sess, "acme.net") })
	eventually(t, "the run to be summarized", func() bool { return strings.Contains(logs.String(), "added=1") })
	if out := logs.String(); !strings.Contains(out, "horizontal correlation widened scope") ||
		!strings.Contains(out, "domain=acme.net") {
		t.Errorf("the addition was not logged:\n%s", out)
	}
}

// A candidate the scope refuses is logged with the reason, once: a later
// run that is refused the same way says nothing.
func TestExpandLogsCandidateNotAdded(t *testing.T) {
	sess := plugintest.NewSession(t)
	// the policy asks more confidence of a domain than one certificate gives
	sess.Config().Transformations = map[string]*config.Transformation{
		"organization->all": {From: "organization", To: "all", TTL: 1440, Confidence: 100},
		"fqdn->all":         {From: "fqdn", To: "all", TTL: 1440, Confidence: 100},
	}
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	var logs lockedBuffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals = time.Millisecond, nil

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	certificateOf(t, sess, org, "aa11", "www.acme.net")
	e := &et.Event{Session: sess, Entity: org}
	h.expandRelatedDomains(e, org)
	time.Sleep(20 * time.Millisecond)
	h.expandRelatedDomains(e, org)

	if inScope(sess, "acme.net") {
		t.Fatal("a candidate below the policy's confidence was added")
	}
	out := logs.String()
	if n := strings.Count(out, "horizontal correlation did not add a candidate"); n != 1 {
		t.Errorf("the refusal was logged %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "domain=acme.net") || !strings.Contains(out, "reason=") {
		t.Errorf("the refusal does not name the domain and the reason:\n%s", out)
	}
	if n := strings.Count(out, "horizontal correlation evaluated"); n != 1 {
		t.Errorf("the same counts were logged %d times, want 1:\n%s", n, out)
	}
}

// A run an event asks for inside the gap is put off, and neither replaces a
// scheduled run nor uses one up: the first scheduled run still comes at its
// time, though the wait after it is long.
func TestEventRunsLeaveTheScheduledRunsAlone(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals, h.drainCheck = 30*time.Millisecond, []time.Duration{120 * time.Millisecond, time.Hour}, 0
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	run := func(*evaluation) { runs.Add(1) }
	h.evaluate(sess, org, passDomains, run)
	time.Sleep(5 * time.Millisecond)
	// inside the gap: one more run, when the gap has passed
	h.evaluate(sess, org, passDomains, run)
	eventually(t, "the run the gap put off", func() bool { return runs.Load() == 2 })

	// the scheduled run, 120ms after the first
	eventually(t, "the first scheduled run", func() bool { return runs.Load() == 3 })
	time.Sleep(150 * time.Millisecond)
	if n := runs.Load(); n != 3 {
		t.Errorf("runs = %d, want 3: the first, the one put off and one scheduled", n)
	}
}

// When a session has nothing left but background work, each of its passes
// runs a last time, whatever the gap, and the session is not finished
// before it. A last pass that queued nothing is not repeated.
func TestTheLastPass(t *testing.T) {
	sess := plugintest.NewSession(t)
	h := NewHorizontals().(*horizPlugin)
	h.evalGap, h.reevals, h.drainCheck = time.Hour, nil, 10*time.Millisecond
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})

	var runs atomic.Int32
	h.evaluate(sess, org, passDomains, func(*evaluation) { runs.Add(1) })
	if sess.Stats().Background() != 1 {
		t.Fatalf("background work while the last pass is awaited: %d, want 1", sess.Stats().Background())
	}

	eventually(t, "the last pass", func() bool { return runs.Load() == 2 })
	eventually(t, "the watcher to end", func() bool { return sess.Stats().Background() == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Errorf("runs = %d, want 2: the first and the last", n)
	}
}

// A candidate in scope already is counted as in scope, whatever its
// evidence says now: a domain that was admitted is one of the organization's
// own from then on, and what is left of its evidence may be its own word
// alone, which the rule would leave for review.
func TestEvaluatedCountsWhatIsInScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	var logs lockedBuffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))
	h := NewHorizontals().(*horizPlugin)
	h.reevals = nil

	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.com"})
	sess.Edge(t, cr, link("organization"), org)
	for _, d := range []string{"acme.com", "acme.net"} {
		dr := sess.Asset(t, &oamreg.DomainRecord{Domain: d, Name: d, ID: "D-" + d})
		sess.Edge(t, dr, link("registrant_contact"), cr)
		sess.Asset(t, &oamdns.FQDN{Name: d})
	}
	// acme.net was admitted before this run; its registrant's word is all
	// that is stored of it now
	if !h.widenScopeToDomain(sess.Ctx(), sess, "acme.net", 80,
		et.AdmissionEvidence{Signal: "shared-registrant-org", Strength: et.StrengthStrong}) {
		t.Fatal("acme.net was not admitted")
	}

	h.expandRelatedDomains(&et.Event{Session: sess, Entity: org}, org)
	if out := logs.String(); !strings.Contains(out, "candidates=2 strong=0 added=0 in_scope=1 for_review=1") {
		t.Errorf("the domain in scope already was not counted as in scope:\n%s", out)
	}
}
