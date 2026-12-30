// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"strings"
	"testing"

	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

func admissionRequest(strength string) *et.AdmissionRequest {
	return &et.AdmissionRequest{
		Entity:     &dbt.Entity{ID: "1", Asset: &oamdns.FQDN{Name: "owasp-arts.org"}},
		For:        &dbt.Entity{ID: "2", Asset: &oamorg.Organization{ID: "owasp:1", Name: "OWASP Foundation"}},
		Via:        "Horizontals",
		Confidence: 60,
		Evidence: []et.AdmissionEvidence{{Signal: "shared-favicon", Strength: strength,
			Cites: []*dbt.Entity{{ID: "3", Asset: &oamdns.FQDN{Name: "www.owasp.org"}}}},
			{Signal: "shared-page-title", Strength: strength}},
	}
}

func TestAdmissionModelTakesOnlyOpenCases(t *testing.T) {
	a := &AdmissionModel{Model: &replyModel{}, ModelID: "test"}
	if _, ok, _ := a.Decide(context.Background(), nil, admissionRequest(et.StrengthStrong)); ok {
		t.Error("strong evidence is the evidence rule's to decide")
	}
	req := admissionRequest(et.StrengthSupporting)
	req.For = nil
	if _, ok, _ := a.Decide(context.Background(), nil, req); ok {
		t.Error("a request for no organization was taken")
	}
	v, ok, err := a.Decide(context.Background(), nil, admissionRequest(et.StrengthSupporting))
	if err != nil || !ok || v.Outcome != et.Pending || v.Later == nil {
		t.Fatalf("supporting evidence: %+v, %v, %v", v, ok, err)
	}
	// strong evidence that is one party's word waits for review, and the
	// model's answer goes with it as advice
	own := admissionRequest(et.StrengthStrong)
	own.OneSided = true
	if v, ok, err := a.Decide(context.Background(), nil, own); err != nil || !ok || v.Outcome != et.Pending {
		t.Errorf("one party's strong evidence: %+v, %v, %v", v, ok, err)
	}
	// strong evidence the rule would admit is checked by the model when
	// the request asks
	checked := admissionRequest(et.StrengthStrong)
	checked.Check = true
	if v, ok, err := a.Decide(context.Background(), nil, checked); err != nil || !ok || v.Outcome != et.Pending {
		t.Errorf("a checked request: %+v, %v, %v", v, ok, err)
	}
}

func TestAdmissionModelDecides(t *testing.T) {
	for _, tc := range []struct {
		reply               string
		outcome, conclusion et.AdmissionOutcome
		reason              string
	}{
		{`{"decision":"admit","confidence":0.9,"reason":"same favicon as www.owasp.org"}`, et.Admitted,
			et.Admitted, "same favicon"},
		{`{"decision":"admit","confidence":0.6,"reason":"weak"}`, et.Rejected, et.Admitted, "below 80"},
		{`{"decision":"reject","confidence":0.8,"reason":"a template icon"}`, et.Rejected, et.Rejected, "template"},
	} {
		m := &replyModel{reply: tc.reply}
		a := &AdmissionModel{Model: m, ModelID: "test"}
		v, _, _ := a.Decide(context.Background(), nil, admissionRequest(et.StrengthSupporting))
		got, err := v.Later(context.Background())
		if err != nil || got.Outcome != tc.outcome || got.Conclusion != tc.conclusion ||
			!strings.Contains(got.Rationale, tc.reason) {
			t.Errorf("%s: %+v, %v", tc.reply, got, err)
		}

		asked := m.asked[len(m.asked)-1].Text
		for _, want := range []string{"Organization: OWASP Foundation", "Asset: FQDN owasp-arts.org",
			"shared-favicon (supporting): Shared favicon", "Seen on: FQDN www.owasp.org"} {
			if !strings.Contains(asked, want) {
				t.Errorf("the model was not told %q:\n%s", want, asked)
			}
		}
	}

	// the expansion policy's confidence, when higher, is the bar
	req := admissionRequest(et.StrengthSupporting)
	req.PolicyConfidence = 95
	a := &AdmissionModel{Model: &replyModel{reply: `{"decision":"admit","confidence":0.9,"reason":"same favicon"}`},
		ModelID: "test"}
	v, _, _ := a.Decide(context.Background(), nil, req)
	if got, _ := v.Later(context.Background()); got.Outcome != et.Rejected || !strings.Contains(got.Rationale, "below 95") {
		t.Errorf("a policy asking for 95: %+v", got)
	}

	a = &AdmissionModel{Model: &replyModel{reply: "not json"}, ModelID: "test"}
	v, _, _ = a.Decide(context.Background(), nil, admissionRequest(et.StrengthSupporting))
	if _, err := v.Later(context.Background()); err == nil {
		t.Error("an unreadable reply must be an error, which leaves the asset out")
	}
}

// On one supporting signal, which fits a vendor as well as a sister site,
// the model's admission is advice: a person decides. A request the rule
// would admit on its own is not held to it.
func TestAdmissionModelNeedsTwoSignals(t *testing.T) {
	a := &AdmissionModel{Model: &replyModel{reply: `{"decision":"admit","confidence":0.95,"reason":"allowed"}`},
		ModelID: "test"}
	lone := admissionRequest(et.StrengthSupporting)
	lone.Evidence = []et.AdmissionEvidence{{Signal: "allowed-origin", Strength: et.StrengthSupporting},
		{Signal: "allowed-origin", Strength: et.StrengthSupporting}}
	v, _, _ := a.Decide(context.Background(), nil, lone)
	got, err := v.Later(context.Background())
	if err != nil || got.Outcome != et.Rejected || got.Conclusion != et.Admitted ||
		!strings.Contains(got.Rationale, "one signal alone") {
		t.Errorf("one signal: %+v, %v", got, err)
	}

	checked := admissionRequest(et.StrengthStrong)
	checked.Check = true
	checked.Evidence = checked.Evidence[:1]
	v, _, _ = a.Decide(context.Background(), nil, checked)
	if got, err := v.Later(context.Background()); err != nil || got.Outcome != et.Admitted {
		t.Errorf("a checked request on one strong signal: %+v, %v", got, err)
	}
}

// Each model that decides from collected text is told that the text is
// data, since the party being judged may have written it.
func TestDecidingModelsAreToldTheEvidenceIsData(t *testing.T) {
	said := func(m *replyModel) bool {
		return len(m.asked) > 0 && m.asked[0].Role == "system" && strings.HasSuffix(m.asked[0].Text, evidenceIsData)
	}

	adm := &replyModel{reply: `{"decision":"reject","confidence":0.9,"reason":"a vendor"}`}
	v, _, err := (&AdmissionModel{Model: adm, ModelID: "test"}).Decide(context.Background(), nil,
		admissionRequest(et.StrengthSupporting))
	if err != nil || v.Later == nil {
		t.Fatalf("admission: %+v, %v", v, err)
	}
	if _, err := v.Later(context.Background()); err != nil || !said(adm) {
		t.Errorf("the admission model was not told: %v", err)
	}

	kind := &replyModel{reply: `{"kind":"unclear","confidence":0.5,"reason":"nothing settles it","cites":[]}`}
	if _, err := (&NameKindModel{Model: kind, ModelID: "test"}).Decide(context.Background(),
		&et.NameKindQuestion{Name: "Acme Hosting"}); err != nil || !said(kind) {
		t.Errorf("the name-kind model was not told: %v", err)
	}

	acct := &replyModel{reply: `{"relevance":"unclear","confidence":0.5,"reason":"nothing settles it","cites":[]}`}
	if _, err := (&AccountRelevanceModel{Model: acct, ModelID: "test"}).Decide(context.Background(),
		&et.AccountRelevanceQuestion{Platform: "Example", Handle: "acme"}); err != nil || !said(acct) {
		t.Errorf("the account-relevance model was not told: %v", err)
	}
}
